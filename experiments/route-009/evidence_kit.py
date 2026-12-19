"""Export edits without answers, and offer a separate optional C demonstration."""
from collections import Counter
import csv
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from device_kit import shared
from evidence_fixture import load_task, require


def edits(folder):
    token, _, sections = load_task(folder)
    output = StringIO(newline="")
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(("section", "node", "event", "answer_index", "kind", "signature_offset",
                     "link_offset", "link_field", "record_sha256"))
    index = 0
    counts, links = Counter(), Counter()
    for section, (_, histories) in enumerate(sections):
        for node, records in histories:
            for local, record in enumerate(records):
                if record[4] in (2, 3):
                    kind = record[28]
                    broadcast = record[4] == 3 and kind == 1
                    field = "source" if broadcast else "port"
                    writer.writerow((section, node, local, index, kind, len(record) - 1,
                                     19 if broadcast else 5, field, sha256(record).hexdigest()))
                    counts[str(kind)] += 1
                    links[field] += 1
                index += 1
    results = json.loads((HERE / "checked-results.json").read_bytes())
    require(token.hex() == results["exercise"] and index == results["records"]
            and counts == results["frames_by_kind"] and links == {"source": 230, "port": 3623},
            "edit coverage")
    return output.getvalue().encode("ascii")


def examples():
    files = {"START.md": (HERE / "evidence-example.md").read_bytes()}
    for group, names in (
        ("route-009", ("evidence.c", "evidence.h", "evidence_host.c", "test_evidence.c",
                       "evidence_fixture.py", "evidence_run.sh", "evidence_failures.py",
                       "evidence_cpu.py", "link_cpu.py", "device_cpu.py", "link.c", "link.h",
                       "attempt.c", "attempt.h")),
        ("wire-001", ("ipvx.h", "ipvx.c")),
    ):
        for name in names:
            files[f"experiments/{group}/{name}"] = (HERE.parent / group / name).read_bytes()
    return shared.archive(files)


def export(folder, dest):
    files = {f"start-{lang}.md": (HERE / f"evidence-edits-{lang}.md").read_bytes()
             for lang in ("en", "ru")}
    files["edits.csv"] = edits(folder)
    dest.mkdir(mode=0o700)
    for name, blob in (("edits", shared.archive(files)), ("c-example", examples())):
        path = dest / f"ipvx-route-009-{name}.zip"
        with path.open("xb") as stream:
            stream.write(blob)
        print(sha256(blob).hexdigest(), path.name)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: evidence_kit.py SIGNED_TASK_DIRECTORY NEW_DESTINATION")
    export(Path(sys.argv[1]), Path(sys.argv[2]))
