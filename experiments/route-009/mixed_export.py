"""Prepare original Ethernet files for Go from a locally verified trial index."""
from hashlib import sha256
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from mixed_review import ASSIGNMENTS, CASES, bounded, check, document, envelope, unpack


def export(source, index, target):
    """Use a trusted local mixed_review output. It pins bytes, never output paths."""
    summary = document(bounded(index, 256 << 10))
    schedule = [(n, k) for n in ASSIGNMENTS for k in CASES]
    check(summary["schema"] == "ROUTE-009/mixed-ethernet/1" and
          [(r["placement"], r["case"]) for r in summary["trials"]] == schedule, "trial index")
    check(source.is_dir() and not source.is_symlink() and
          {p.name for p in source.iterdir()} == {f"go{n}" for n in ASSIGNMENTS}, "assignment set")
    target.mkdir(mode=0o700)
    for n in ASSIGNMENTS:
        folder = source/f"go{n}"
        check(folder.is_dir() and not folder.is_symlink() and
              {p.name for p in folder.iterdir()} == {k+".tar" for k in CASES}, "trial set")
        (target/f"go{n}").mkdir(mode=0o700)
    with tempfile.TemporaryDirectory() as work:
        inner = Path(work)/"ethernet.tar"
        for (node, case), entry in zip(schedule, summary["trials"], strict=True):
            raw = bounded(source/f"go{node}"/(case+".tar"), 3 << 20)
            check(sha256(raw).hexdigest() == entry["archive_sha256"], "recording changed")
            files = envelope(raw, 1+int(node in CASES[case]))
            check(sha256(files["ethernet.tar"]).hexdigest() == entry["ethernet_sha256"],
                  "inner capture changed")
            inner.write_bytes(files["ethernet.tar"])
            unpack(inner, target/f"go{node}"/case)


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("usage: mixed_export.py RECORDINGS LOCAL_REVIEW_JSON NEW_DIRECTORY")
    export(*map(Path, sys.argv[1:]))
