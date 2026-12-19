"""Reproducible, separate worker specification, data reviewer and trusted fixture."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import sys
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
from mixed_review import CASES, bounded, check, controls
from port_kit import build as transit, shared

COMMON = {
    "bcp": "__init__ build core journal state wire",
    "runners": "__init__",
    "runners/bcp02": "__init__ routes",
    "experiments/route-001": "select_path",
    "experiments/route-003": "mesh topology",
    "experiments/route-005": "profile5 worker",
    "experiments/route-006": "node6 profile6",
    "experiments/route-007": "node7 profile7",
    "experiments/route-008": "node8 profile8",
    "experiments/route-009": "attempts node9 ethernet",
}
READER = {
    "experiments/route-003": "capture_reader",
    "experiments/route-005": "protocol unpack",
    "experiments/route-006": "audit6 six_protocol",
    "experiments/route-007": "seven_protocol",
    "experiments/route-008": "audit8 eight_protocol",
    "experiments/route-009": "audit9 capture_replay nine_protocol mixed_review mixed_observations mixed_export",
}
LAB = {
    "experiments/route-003": "fabric",
    "experiments/route-005": "run",
    "experiments/route-006": "supervisor6",
    "experiments/route-009": "mixed_ethernet",
}


def sources(extra, paths):
    files = {}
    for group in (COMMON, extra):
        for folder, stems in group.items():
            for stem in stems.split():
                name = f"{folder}/{stem}.py"
                files[name] = bounded(ROOT/name, 262144)
    for name in ("bcp/requirements.lock", *paths):
        files[name] = bounded(ROOT/name, 262144)
    return files


def build():
    # Keep the existing queue exercise and its separately pinned archive intact.
    original, _ = transit(clarified=True)
    with ZipFile(BytesIO(original)) as archive:
        task = {name: archive.read(name) for name in
                ("registry.json", "checkpoint-example.json", "parameters.json",
                 "wire-format.json", "NOTES.md")}
        task["TRANSIT.md"] = archive.read("START.md")
    task["START.md"] = bounded(HERE/"mixed-ethernet-exercise.md", 32768)

    _, baseline = controls()
    reader = sources(READER, ["experiments/route-009/ethernet-results.json"])
    reader["START.md"] = bounded(HERE/"mixed-ethernet-review.md", 16384)
    for case in CASES:
        path = f"experiments/route-009/ethernet/{case}.tar"
        raw = bounded(ROOT/path, 2 << 20)
        check(sha256(raw).hexdigest() == baseline[case]["archive_sha256"], "control changed")
        reader[path] = raw

    lab = sources(LAB, ["experiments/stack-002/ethernet.Dockerfile",
                        "experiments/wire-001/ipvx.c", "experiments/wire-001/ipvx.h",
                        "experiments/wire-001/capture.c", "experiments/route-009/mixed-capture.sh"])
    lab["START.md"] = bounded(HERE/"mixed-ethernet-lab.md", 16384)
    return {name+".zip": shared.archive(files) for name, files in
            (("exercise", task), ("review", reader), ("lab", lab))}


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: mixed_kit.py NEW_DIRECTORY")
    dest = Path(sys.argv[1])
    material = build()
    dest.mkdir(mode=0o700)
    for name, raw in material.items():
        with (dest/name).open("xb") as file:
            file.write(raw)
        print(sha256(raw).hexdigest(), name)
