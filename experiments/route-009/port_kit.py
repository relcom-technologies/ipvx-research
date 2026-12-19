"""Build the separate ROUTE-009 router specification and local reviewer packages."""
from hashlib import sha256
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
from router_port import PROFILE, view
from device_kit import shared
from capture_reader import bounded, document


# An allow-list keeps unrelated experiments, evidence and local files out.
REVIEW = {
    "bcp": "__init__ build core journal state wire",
    "runners": "__init__",
    "runners/bcp02": "__init__ routes",
    "experiments/route-003": "capture_reader mesh topology",
    "experiments/route-005": "profile5 protocol worker",
    "experiments/route-006": "node6 profile6 six_protocol",
    "experiments/route-007": "node7 profile7 seven_protocol test_seven_nodes",
    "experiments/route-008": "eight_protocol node8 profile8",
    "experiments/route-009": "attempts mixed_mesh mixed_peer node9 router_port",
}


def exercise(*, clarified=False):
    common = document(bounded(HERE.parent/"route-003/evidence/inputs.json", 2 << 20))
    fixed = {name: common[name] for name in ("interfaces", "edges", "connections", "profile", "utc")}
    fixed["nodes"] = [{k: row[k] for k in ("nft", "epoch", "roles", "status", "owner")}
                      for row in common["nodes"]]
    sample = document(bounded(HERE.parent/"route-008/evidence/cross/bootstrap.json", 65536))["roster"]
    checkpoint = view(sample).packet.checkpoint.encode()
    if fixed["profile"] != PROFILE.hex() or len(checkpoint) != 80:
        raise ValueError("unexpected registry")
    spec = ROOT/"docs/proposals/bcp-0.2"
    profile = document(bounded(spec/"profile.json", 65536))
    task = {
        "START.md": bounded(HERE/"port-exercise.md", 32768),
        "registry.json": shared.encoded(fixed),
        "checkpoint-example.json": shared.encoded(dict(roster=sample, root=checkpoint[40:72].hex(),
                                                checkpoint=checkpoint.hex())),
        "parameters.json": shared.encoded({key: profile[key] for key in ("constants", "crypto")}),
        "wire-format.json": bounded(spec/"wire-format.json", 65536),
    }
    if clarified:
        task["NOTES.md"] = bounded(HERE/"port-notes.md", 16384)
    return shared.archive(task)


def build(*, clarified=False):
    review = {"START.md": bounded(HERE/"port-review.md", 16384)}
    # Only the historical queue uses these original comparison bytes.
    selector = bounded(HERE/"port-v1/select_path.py.txt", 16384)
    if sha256(selector).hexdigest() != "dfd1cac08ef59174a95d4ebd6d59a638ce1ccf695d71ce34898bb1028306b529":
        raise ValueError("unexpected v1 route selector")
    review["experiments/route-001/select_path.py"] = selector
    for folder, stems in REVIEW.items():
        for stem in stems.split():
            path = f"{folder}/{stem}.py"
            review[path] = bounded(ROOT/path, 262144)
    for path in ("bcp/requirements.lock", "experiments/route-009/mixed-results.json",
                 "experiments/route-009/port-results.json"):
        review[path] = bounded(ROOT/path, 65536)
    return exercise(clarified=clarified), shared.archive(review)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--clarified"]:
        sys.argv.pop(1)
        shared.write(lambda: build(clarified=True))
    else:
        shared.write(build)
