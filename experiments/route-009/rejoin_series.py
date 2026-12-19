"""Read all 48 supplier cases or three rotations of the local project series."""
from collections import Counter
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from rejoin_review import FRAMES, bounded, canonical, check, digest, document, recording
from profile8 import path, payload


def cases():
    for i in range(6):
        for j in (i, (i+1) % 6):
            for mode in ("data", "receipt"):
                for timing in ("early", "late"):
                    yield i, j, mode, timing


def label(rotation, i, j, mode, timing):
    prefix = "" if rotation is None else str(rotation)+"-"
    return f"{prefix}{i}-{j}-{mode}-{timing}"


def costs(mode):
    # All Ethernet sends, even the one with no corresponding receive call.
    first = 14*(282+402+402) + 4*sum(398+144*i for i in range(7))
    recovery = 2*(282+402+402+398) + 2*sum(398+144*i for i in range(7))
    sent = first + recovery + 14*7*(1514+1476)
    return (sent+4*1514, 1514) if mode == "data" else (sent+7*1514+4*1476, 1476)


def observations(row, rotation, local):
    """Match the project's local declarations, which cannot be inferred from frames."""
    n, i, j = row["origin"], row["primary"], row["backup"]
    p, s = path(3, i), path(23, j)
    index = (p[3], p[4], s[3], s[4]).index(row["target"])
    slot = (j, i+j, i, i+2*j)[index]
    router = ("wasm", "js", "go")[(slot+rotation) % 3]
    content = b"".join(payload(n, k) for k in range(12))
    check(type(local) is dict and type(local.get("controls")) is str and
          len(local["controls"]) == 64 and bytes.fromhex(local["controls"]).hex() == local["controls"],
          "controller digest")
    expected = dict(row, controls=local["controls"], content=digest(content).hex(),
                    duplicates=int(row["mode"] == "receipt"), available=row["timing"] == "early",
                    restarted=router, clean=4)
    check(canonical(local) == canonical(expected), "controller declaration")
    return router


def series(folder, project=True):
    check(folder.is_dir() and not folder.is_symlink(), "recording directory")
    rotations = range(3) if project else (None,)
    names = {label(r, *case) for r in rotations for case in cases()}
    files = {name+".json" for name in names}
    if project:
        files.add("measured.json")
    check({f.name for f in folder.iterdir()} == files, "series inventory")
    if project:
        measured = document(bounded(folder/"measured.json", 262144))
        check(set(measured) == {"trials", "module_sha256"} and set(measured["trials"]) == names
              and measured["module_sha256"] ==
              "558f3dd872b75892f32f740766a906190d0ae0113fd44bc3b16ccac5576c9d1a", "project baseline")
    seen, signatures, restarted, totals = set(), [], Counter(), Counter()
    for r in rotations:
        records, local_states = [], []
        for args in cases():
            key = label(r, *args)
            filename = folder/(key+".json")
            row = recording(filename)
            check(label(r, row["primary"], row["backup"], row["mode"], row["timing"]) == key, "case")
            raw = bounded(filename, 1 << 20)
            check(digest(raw).hex() == row.pop("evidence"), "record changed")
            keys = {k for pair in document(raw)["roster"] for k in pair}
            check(len(keys) == 84 and seen.isdisjoint(keys), "public key reuse")
            seen.update(keys)
            check(row["frames"] == FRAMES[row["mode"]] and
                  (row["octets"], row["omitted"]) == costs(row["mode"]), "byte accounting")
            totals.update({k: row[k] for k in ("frames", "exchanges", "lost", "octets", "omitted")})
            records.append(row)
            if project:
                local = measured["trials"][key]
                kind = observations(dict(row, evidence=digest(raw).hex()), r, local)
                restarted[row["target"], kind] += 1
                local_states.append([local[k] for k in ("controls", "content", "duplicates", "available")])
        signatures.append([digest(canonical(records)).hex(), digest(canonical(local_states)).hex()])
    check(all(pair == signatures[0] for pair in signatures), "rotations differ")
    result = dict(trials=len(names), public_keys=len(seen), totals=dict(totals), public=signatures[0][0])
    if project:
        check(len(restarted) == 36 and set(restarted.values()) == {4}, "restart coverage")
        result["controller"] = signatures[0][1]
    return result


if __name__ == "__main__":
    check(len(sys.argv) == 3 and sys.argv[1] in ("supplier", "project"),
          "usage: rejoin_series.py supplier|project DIRECTORY")
    print(canonical(series(Path(sys.argv[2]), sys.argv[1] == "project")).decode("ascii"))
