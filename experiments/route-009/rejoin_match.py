"""Compare project measurements with the archived first observations.

Run the extracted public reviewer first. This small project-only check
binds its report to the recorded comparison and the raw summaries.
"""
from hashlib import sha256
import json
from pathlib import Path
import sys


HERE = Path(__file__).resolve().parent


def require(ok, label):
    if not ok:
        raise ValueError(label)


def identity(folder, names):
    h = sha256()
    for name in sorted(names):
        value = sha256((folder/name).read_bytes()).hexdigest()
        h.update(f"{value}  {name}\n".encode("ascii"))
    return h.hexdigest()


def match(mixed, singles, result, original):
    first = json.loads((HERE/"rejoin-first.json").read_bytes())
    same = json.loads((HERE/"rejoin-single.json").read_bytes())
    require(result == same["comparison"], "combined normalized result")
    require(result["public"] == first["series"]["public"] and
            result["controller"] == first["series"]["controller"], "mixed result")
    require(all(result["totals"][k] == v*2 for k, v in first["series"]["totals"].items()),
            "combined totals")
    raw = [(mixed/"measured.json", first["measured_sha256"])]
    for rotation, expected in enumerate(first["manifest_sha256"]):
        names = [p.name for p in mixed.glob(str(rotation)+"-*.json")]
        require(len(names) == 48 and (identity(mixed, names) == expected) == original,
                "mixed recording identity")
    for kind in ("wasm", "js", "go"):
        rows = [p.name for p in (singles/kind).glob("*.json")]
        hashes = same["implementations"][kind]
        require(len(rows) == 48 and
                (identity(singles/kind, rows) == hashes["manifest_sha256"]) == original,
                "single recording identity")
        raw.append((singles/(kind+".json"), hashes["measured_sha256"]))
    for filename, expected in raw:
        require((sha256(filename.read_bytes()).hexdigest() == expected) == original,
                "local summary identity")


if __name__ == "__main__":
    require(len(sys.argv) == 5 and sys.argv[1] in ("original", "repeat"),
            "usage: rejoin_match.py original|repeat MIXED SINGLES VERIFIED_REPORT")
    out = json.loads(Path(sys.argv[4]).read_bytes())
    match(Path(sys.argv[2]), Path(sys.argv[3]), out, sys.argv[1] == "original")
    print("verified rejoin comparison", sys.argv[1], json.dumps(out, sort_keys=True))
