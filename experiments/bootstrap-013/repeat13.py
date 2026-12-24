"""Verify the retained trial and reproduce its decisions with fresh inputs."""
import hashlib
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from verify13 import encode, verify
from run13 import run


def decisions(report):
    return {k: v for k, v in report.items() if k not in ("sha256", "profiles")}


def check_fresh(original, trial, field):
    a, b = original[field], trial[field]
    if not a or type(a) is not type(b) or len(a) != len(b):
        raise ValueError("changed coverage for " + field)
    if isinstance(a, dict):
        if a.keys() != b.keys():
            raise ValueError("changed names for " + field)
        a, b = a.values(), b.values()
    if len(set(a).union(b)) != len(a) + len(b):
        raise ValueError("repeated value in " + field)


def repeat(binary, *, delayed=False):
    if delayed:
        from delay13 import run as collect
        from verify_delay13 import verify as check
        directory_name, summary = "delayed", "delay-review.json"
    else:
        collect, check = run, verify
        directory_name, summary = "evidence", "review.json"
    if not binary.is_absolute():
        raise ValueError("absolute path to the Go evaluator required")
    keys, nonces = set(), set()
    original = check(HERE / directory_name, binary, keys=keys, nonces=nonces)
    retained = encode(original)
    if (HERE / summary).read_bytes() != retained:
        raise ValueError("retained review differs from verified evidence")
    first_counts = len(keys), len(nonces)
    with TemporaryDirectory(prefix="bootstrap-013-") as directory:
        root = Path(directory).resolve() / "evidence"
        collect(root)
        trial = check(root, binary, keys=keys, nonces=nonces)

    if not all(first_counts) or (len(keys), len(nonces)) != tuple(2*n for n in first_counts):
        raise ValueError("unexpected key or nonce coverage across trials")
    for field in ("sha256", "profiles"):
        check_fresh(original, trial, field)
    results = decisions(trial)
    if encode(decisions(original)) != encode(results):
        raise ValueError("changed trial results")
    return dict(reference_sha256=hashlib.sha256(retained).hexdigest(),
                repeat_sha256=hashlib.sha256(encode(trial)).hexdigest(),
                distinct_keys=len(keys), distinct_nonces=len(nonces),
                matching_results=True, fresh_profiles=True, fresh_evidence_hashes=True,
                independent_operator=False, results=results)


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3) or sys.argv[2:] not in ([], ["--delayed"]):
        sys.exit("usage: repeat13.py ABS_GO_BINARY [--delayed]")
    sys.stdout.buffer.write(encode(repeat(Path(sys.argv[1]), delayed=len(sys.argv) == 3)))
