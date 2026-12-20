"""Recheck a project series offline and exercise the reader on altered copies."""
from copy import deepcopy
from itertools import product
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from transit_review import baseline, bounded, canonical, check, document, recording, review


def controls(path):
    original = document(bounded(path, 8 << 20))
    for kind in (5, 6):
        i = next(i for i, (sent, received, a, b, raw) in enumerate(original["frames"])
                 if sent != received and bytes.fromhex(raw)[20] == kind)
        for change in ("time", "missing", "order", "mode", "key", "bytes"):
            sample = deepcopy(original)
            rows = sample["frames"]
            if change == "time":
                rows[i][1] += 1
            elif change == "missing":
                del rows[i]
            elif change == "order":
                j = next(j for j in range(i+1, len(rows)) if rows[j][:2] == rows[i][:2]
                         and rows[j][2:4] == rows[i][3:1:-1])
                rows[i], rows[j] = rows[j], rows[i]
            elif change == "mode":
                sample["mode"] = "steady"
            elif change == "key":
                roster = sample["roster"]
                a, b = rows[i][2]-1, rows[i][3]-1
                roster[a][0], roster[b][0] = roster[b][0], roster[a][0]
            else:
                wire = bytearray.fromhex(rows[i][4])
                wire[-1] ^= 1
                rows[i][4] = wire.hex()
            try:
                review(sample)
            except ValueError:
                continue
            raise ValueError(f"reader accepted changed {change} for kind {kind}")


def series(folder, first):
    check(folder.is_dir() and not folder.is_symlink(), "series directory")
    expected = baseline()
    check(expected.pop("revision") == "78ea853990b9d5670a3f0b4f712a5bf03a3ea753", "baseline revision")
    measured = document(bounded(folder/"measured.json", 16384))
    check(type(measured) is dict and set(measured) == set(expected), "series fields")
    if first:
        check(canonical(measured) == canonical(expected), "original measurement")
    kinds = ("wasm", "js", "go")
    cases = {f"{a}-{b}-{mode}": mode for a, b in product(kinds, repeat=2)
             for mode in ("steady", "renew")}
    check(set(measured["evidence"]) == set(expected["evidence"]) == set(cases)
          and set(measured["modes"]) == {"steady", "renew"}, "case names")
    check({p.name for p in folder.iterdir()} == {name+".json" for name in cases} | {"measured.json"},
          "unexpected series contents")
    seen, modes = set(), {}
    for label, mode in cases.items():
        result = recording(folder/(label+".json"), mode, seen=seen)
        evidence = result.pop("evidence")
        check(evidence == measured["evidence"][label], "recording digest " + label)
        check(result == modes.setdefault(mode, result), "public results differ")
        # A series summary can bind live claims to the published values.
        # Plaintext, readiness and exits are observable only in a live trial.
        reference = expected["modes"][mode]
        comparison = dict(reference)
        if not first:
            comparison.update(result)
        check(canonical(comparison) == canonical(measured["modes"][mode]), "series summary " + label)
    check(len(seen) == measured["public_keys"] == expected["public_keys"] == 1512
          and measured["module_sha256"] == expected["module_sha256"], "series keys or image")
    controls(folder/"wasm-wasm-renew.json")
    print("verified 18 transit recordings, 1512 public keys, 12 reader controls", canonical(modes).decode())


if __name__ == "__main__":
    check(len(sys.argv) == 3 and sys.argv[1] in ("first", "repeat"),
          "usage: transit_verify.py first|repeat SERIES")
    series(Path(sys.argv[2]), sys.argv[1] == "first")
