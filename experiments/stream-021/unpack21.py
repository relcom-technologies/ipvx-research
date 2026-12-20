"""Stage the twelve published STREAM-021 archives for a separate offline reader."""
from hashlib import sha256
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from verify21 import FILES, INPUT_LIMIT, PLAN, bounded, check, document, unpack


def extract(folder, target, *, experiment="STREAM-021"):
    manifest = document(bounded(folder/"observed.json", 65536))
    check(manifest["schema"] == experiment+"/results/1", "result schema")
    target.mkdir(mode=0o700)
    trials = [(source, total, mode) for total, mode in PLAN for source in (1, 2)]
    for case, record in zip(trials, manifest["trials"], strict=True):
        check((record["source"], record["total"], record["mode"]) == case, "trial order")
        name = "-".join(map(str, case))
        archive = folder/(name+".tar.xz")
        check(sha256(bounded(archive, INPUT_LIMIT)).hexdigest() == record["archive_sha256"],
              "unexpected archive")
        work = target/name
        work.mkdir(mode=0o700)
        unpack(archive, work, limits=FILES)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: unpack21.py EVIDENCE NEW_DIRECTORY")
    extract(Path(sys.argv[1]), Path(sys.argv[2]))
