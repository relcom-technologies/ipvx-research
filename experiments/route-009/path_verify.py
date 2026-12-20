"""Replay the three archived project series without executing any participant."""
from collections import Counter
from copy import deepcopy
from itertools import product
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from path_review import FRAMES, bounded, canonical, check, digest, document, path, payload, review


def controls(record):
    index, = [k for k, row in enumerate(record["frames"]) if row[1] == -1]
    for change in ("receive", "signature", "missing", "placement"):
        edited = deepcopy(record)
        row = edited["frames"][index]
        if change == "receive":
            row[1] = row[0]
        elif change == "signature":
            raw = bytearray.fromhex(row[4])
            raw[-1] ^= 1
            row[4] = raw.hex()
        elif change == "missing":
            del edited["frames"][index]
        else:
            edited["backup"] = (edited["backup"] + 1) % 6
        try:
            review(edited)
        except ValueError:
            continue
        raise ValueError(f"reader accepted inconsistent {change}")


def series(folder, rotation, seen, original=False):
    check(folder.is_dir() and not folder.is_symlink() and rotation in (0, 1, 2), "series parameters")
    check(not original or rotation == 0, "initial placement")
    first = document(bounded(HERE/"path-first.json", 131072))
    measured = document(bounded(folder/"measured.json", 131072))
    expected = {f"{i}-{j}-{mode}" for i, j, mode in product(range(6), range(6), FRAMES)}
    check({f.name for f in folder.iterdir()} == {name+".json" for name in expected} | {"measured.json"},
          "series inventory")
    check(set(measured["trials"]) == set(first["trials"]) == expected, "summary inventory")
    if original:
        check(canonical(measured) == canonical(first), "first summary changed")
    else:
        check(set(measured) == set(first) | {"rotation"}
              and type(measured["rotation"]) is int and measured["rotation"] == rotation,
              "rotation or summary fields")
    check(measured["module_sha256"] == first["module_sha256"] and measured["public_keys"] == 9072,
          "series identity")
    totals = Counter()
    observations = []
    for label in sorted(expected):
        raw = bounded(folder/(label+".json"), 1 << 20)
        data = document(raw)
        check(canonical(data)+b"\n" == raw, "recording format")
        row = review(data)
        i, j, mode = row["primary"], row["backup"], row["mode"]
        check(label == f"{i}-{j}-{mode}", "recording location")
        evidence = digest(raw).hex()
        keys = {key for pair in data["roster"] for key in pair}
        check(len(keys) == 84 and seen.isdisjoint(keys), "repeated public key")
        seen.update(keys)
        ref = first["trials"][label]
        check(all(ref[k] == v for k, v in row.items()), "public trace " + label)
        check((evidence == ref["evidence"]) == original, "unexpected recording identity")

        # Compare live assertions separately. A capture does not prove a
        # process exit, the choice at the hold boundary or a plaintext.
        n = row["origin"]
        p, s = path(3, i, n), path(23, j, n)
        stopped = {"steady": 0, "data": p[4], "receipt": p[3]}[mode]
        expected_row = dict(row, evidence=evidence, clean=4-int(bool(stopped)), stopped=stopped,
                            controls=ref["controls"], duplicates=int(mode == "receipt"),
                            content=digest(b"".join(payload(n, k) for k in range(8))).hex())
        if not original:
            expected_row["choices"] = [p[3], s[3] if stopped else p[3], p[3], p[3]]
            totals["killed"] += int(bool(stopped))
        check(canonical(measured["trials"][label]) == canonical(expected_row), "summary " + label)
        totals.update({k: expected_row[k] for k in ("frames", "exchanges", "lost", "duplicates", "clean")})
        observations.append([label, row["trace"], ref["controls"], expected_row["content"]])
        if i == j == 0 and stopped:
            controls(data)
    check(canonical(dict(totals)) == canonical(measured["totals"]), "observed totals")
    return digest(canonical(observations)).hex()


if __name__ == "__main__":
    check(len(sys.argv) == 3 and sys.argv[1] in ("first", "0", "1", "2", "all"),
          "usage: path_verify.py first|0|1|2|all DIRECTORY")
    action, folder = sys.argv[1], Path(sys.argv[2])
    seen = set()
    if action == "all":
        results = [series(folder/name, rotation, seen, rotation == 0)
                   for rotation, name in enumerate(("first", "one", "two"))]
        check(len(set(results)) == 1, "rotations differ")
    else:
        results = [series(folder, 0 if action == "first" else int(action), seen, action == "first")]
    print("verified two-path recordings", len(results)*108, "keys", len(seen),
          "reader controls", len(results)*8, "comparison", results[0])
