"""Match four normalized answer files to local trusted results. No supplier code."""
from hashlib import sha256
import json
from pathlib import Path
import sys

NAMES = ("discovery", "pending", "renew", "crossed")
REFERENCE = Path(__file__).resolve().with_name("active-window-results.json")


def compare(directory):
    if (directory.is_symlink() or not directory.is_dir()
            or {p.name for p in directory.iterdir()} != {name + ".json" for name in NAMES}):
        raise ValueError("expected exactly four case files")
    reference = json.loads(REFERENCE.read_bytes())["results"]
    if tuple(row["name"] for row in reference) != NAMES:
        raise ValueError("unexpected reference inventory")
    matches = {}
    for row in reference:
        name = row["name"]
        path = directory / (name + ".json")
        if path.is_symlink() or not path.is_file():
            raise ValueError("expected a regular file for " + name)
        with path.open("rb") as stream:
            raw = stream.read((1 << 20) + 1)
        if not 0 < len(raw) <= 1 << 20:
            raise ValueError("unexpected size for " + name)
        matches[name] = sha256(raw).hexdigest() == row["digest"]
    return matches


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: window_review.py ANSWER_DIRECTORY")
    result = compare(Path(sys.argv[1]))
    print(json.dumps(result, sort_keys=True))
    sys.exit(0 if all(result.values()) else 1)
