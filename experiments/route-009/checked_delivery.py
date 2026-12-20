"""Wrap the pinned signed task for a supplier and export a separate reviewer copy."""
import csv
from hashlib import sha256
from io import BytesIO, StringIO
from pathlib import Path
from struct import unpack_from
import sys
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from checked_kit import bounded, check, document, shared


def decisions(task, expected, sources):
    """Report only decisions 2 and 3. Offsets refer to the unmodified signed task."""
    check(task[:32] == expected[:32], "task binding")
    result = []
    pos, index = 64, 0
    for section in sources:
        pos += 42 * 64
        for device in section["devices"]:
            check(index == device["start"], "local start")
            count, = unpack_from(">H", task, pos)
            pos += 2
            previous = None
            for i in range(count):
                tick, op, port, size = unpack_from(">IBBH", task, pos)
                pos += 8
                frame = task[pos:pos+size]
                pos += size
                start = 32 + index * 201
                row = expected[start:start+201]
                check(len(row) == 201, "incomplete answer")
                code = row[0]
                if code in (2, 3):
                    check(op == 2 and previous is not None and row[1:] == previous[1:],
                          "refusal changed local state")
                    kind = frame[20]
                    check(kind in ((2, 3) if code == 2 else (4,)), "unrelated frame")
                    slot = row[37+82*port:119+82*port]
                    installed = slot[65] & 1
                    sid = frame[58:90] if kind == 4 else frame[306:338]
                    check(not installed or sid != slot[33:65], "expected another session")
                    if slot[0] == kind:
                        check(slot[1:33] != (frame[138:170] if kind == 2 else sid),
                              "expected another attempt")
                    result.append(dict(group=section["group"], trial=section["case"],
                                       device=device["node"], local_index=i, answer_index=index,
                                       processed_us=tick, port=port,
                                       frame={2: "CHALLENGE", 3: "CONFIRM", 4: "ROUTE"}[kind],
                                       decision=code, was_installed=installed,
                                       waiting_for={0: "none", 2: "CHALLENGE", 3: "CONFIRM"}[slot[0]],
                                       state_unchanged=1, frame_sha256=sha256(frame).hexdigest(),
                                       offered_session=sid.hex(),
                                       installed_session=slot[33:65].hex() if installed else "none"))
                previous = row
                index += 1
            check(index == device["end"], "local end")
    check(pos == len(task) and 32+index*201 == len(expected) and len(result) == 62,
          "incomplete signed history")
    output = StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=list(result[0]))
    writer.writeheader()
    writer.writerows(result)
    return output.getvalue().encode()


def deliver(material, dest):
    summary = bounded(HERE/"checked-results.json", 16384)
    results = document(summary)
    archives = {}
    for name in ("exercise", "review"):
        raw = bounded(material/(name+".zip"), 8 << 20)
        check(sha256(raw).hexdigest() == results[name+"_zip_sha256"], "unexpected archive")
        archives[name] = raw
    with ZipFile(BytesIO(archives["exercise"])) as task, ZipFile(BytesIO(archives["review"])) as review:
        table = decisions(task.read("task.bin"), review.read("expected.bin"),
                          document(review.read("sources.json"))["sources"])
    guides = {f"start-{lang}.md": bounded(HERE/f"checked-guide-{lang}.md", 16384)
              for lang in ("en", "ru")}
    supplier = shared.archive(dict(guides, **{"exercise.zip": archives["exercise"]}))
    note = bounded(HERE/"checked-guide-review.md", 16384)
    check(sha256(supplier).hexdigest().encode() in note, "supplier digest changed")
    reviewer = shared.archive({"start-ru.md": note, "review.zip": archives["review"],
                               "decisions.csv": table, "checked-results.json": summary})
    dest.mkdir(mode=0o700)
    for name, blob in (("supplier", supplier), ("reviewer", reviewer)):
        filename = f"ipvx-route-009-{name}.zip"
        with (dest/filename).open("xb") as out:
            out.write(blob)
        print(sha256(blob).hexdigest(), filename)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: checked_delivery.py MATERIAL_DIRECTORY NEW_OUTPUT_DIRECTORY")
    deliver(*map(Path, sys.argv[1:]))
