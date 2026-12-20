"""Compare a recorded post-hold series with the project's first observation."""
from itertools import product
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from return_review import FRAMES, bounded, canonical, check, digest, document, path, recording
from profile8 import payload


def verify(folder, first):
    check(folder.is_dir() and not folder.is_symlink(), "expected directory")
    reference = document(bounded(HERE/"return-first.json", 16384))
    measured = document(bounded(folder/"measured.json", 16384))
    labels = {f"{i}-{r}-{mode}" for i, r, mode in product(range(2), range(3), FRAMES)}
    check(set(measured) == set(reference) and set(measured["trials"]) == set(reference["trials"]) == labels,
          "series fields")
    check({f.name for f in folder.iterdir()} == {name+".json" for name in labels} | {"measured.json"},
          "unexpected series contents")
    seen, signatures = set(), {}
    for name in sorted(labels):
        source = folder/(name+".json")
        row = recording(source)
        original = reference["trials"][name]
        check((row["evidence"] == original["evidence"]) == first, "capture identity")
        check(all(value == original[k] for k, value in row.items() if k != "evidence"), "frame history")
        raw = bounded(source, 1 << 20)
        check(digest(raw).hex() == row["evidence"], "changed capture")
        keys = {key for pair in document(raw)["roster"] for key in pair}
        check(len(keys) == 84 and seen.isdisjoint(keys), "repeated public key")
        seen.update(keys)
        i, case = row["primary"], row["case"]
        n = 1+i
        p, s = path(3, i, n), path(23, 0, n)
        after = p if case == "timer" else s
        data = b"".join(payload(n, k) for k in range(9+int(case == "refresh")))
        # These are comparisons with reported observations. A public
        # recording alone cannot establish exit status or plaintext.
        local = dict(content=digest(data).hex(), clean=4 if case == "refresh" else 3,
                     stopped=0 if case == "refresh" else p[4], choices=[p[3], s[3], after[3], after[3]])
        check(canonical(measured["trials"][name]) == canonical(dict(row, **local)),
              "controller summary")
        signatures[name] = row["trace"]
    check(measured["module_sha256"] == reference["module_sha256"]
          and measured["public_keys"] == len(seen) == 1512
          and canonical(measured["totals"]) == canonical(reference["totals"]), "series comparison")
    print("verified 18 post-hold recordings", digest(canonical(signatures)).hex())


if __name__ == "__main__":
    check(len(sys.argv) == 3 and sys.argv[1] in ("first", "repeat"),
          "usage: return_verify.py first|repeat DIRECTORY")
    verify(Path(sys.argv[2]), sys.argv[1] == "first")
