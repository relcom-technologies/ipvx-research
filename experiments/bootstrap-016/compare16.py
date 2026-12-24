"""Replay additional public collections with a reviewer-owned H4 reader.

A submission is a data directory as emitted by run16.py. No code, path
or command comes from its contents. Compare all identities across runs.
"""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from verify16 import identities, verify, encode, require, digest, regular


def compare(fourth, submissions):
    require(1 <= len(submissions) <= 16, "submit 1 to 16 directories at a time")
    seen = identities()
    baseline = verify(HERE/"evidence", fourth, seen)
    original = encode(baseline)
    require(regular(HERE/"review.json", 65536) == original, "baseline mismatch")
    sizes = dict(profiles=2, keys=36, sessions=24, packets=12, streams=12, nonces=36)
    require({k: len(v) for k, v in seen.items()} == sizes, "baseline coverage")
    hashes = set(baseline["sha256"].values())
    received = []
    for n, folder in enumerate(submissions, 2):
        report = verify(folder, fourth, seen)
        require(encode(report["trials"]) == encode(baseline["trials"]) and
                encode(report["totals"]) == encode(baseline["totals"]), "different observations")
        require(all(len(seen[k]) == n*size for k, size in sizes.items()), "identity coverage")
        inputs = report["sha256"]
        require(inputs.keys() == baseline["sha256"].keys() and hashes.isdisjoint(inputs.values())
                and len(set(inputs.values())) == len(inputs), "repeated record")
        hashes.update(inputs.values())
        received.append(dict(report_sha256=digest(encode(report)), profiles=report["profiles"],
                             sha256=inputs))
    return dict(reference_sha256=digest(original), submissions=received,
                distinct_including_reference={k: len(v) for k, v in seen.items()},
                totals_per_collection=baseline["totals"], matching_schedules=True,
                establishes_origin=False, establishes_independent_operators=False,
                proves_decryption=False, proves_process_exit=False, measures_latency=False)


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.exit("usage: compare16.py ABS_TRUSTED_FOURTH_READER FRESH_DIRECTORY [...]")
    sys.stdout.buffer.write(encode(compare(Path(sys.argv[1]), list(map(Path, sys.argv[2:])))))
