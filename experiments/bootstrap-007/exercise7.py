"""Generate a separate public assembler exercise using only the retained public inputs."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from rehearse import MASKS, digest, flip, require


def encode(data):
    return (json.dumps(data, sort_keys=True, indent=2)+"\n").encode()


def generate():
    queries, answers = [], []
    report = json.loads((HERE/"review.json").read_bytes())["records"]
    notes = []

    def add(source, local, enroll, votes, label, expected=None):
        i = len(queries)+1
        queries.append(dict(id=i, source=source, local=local.hex(),
                            enroll=enroll.hex(), votes=votes.hex()))
        answers.append(dict(id=i, code="ACCEPT" if expected else "REJECT",
                            initial=expected["initial"] if expected else "",
                            final=expected["final"] if expected else "",
                            capture=expected["sha256"]["boot.pcap"] if expected else ""))
        notes.append(label)

    for s in (1, 2):
        for m in MASKS:
            path = HERE/"evidence"/f"{s}-{m}"
            local, enroll, votes = [(path/(n+".bin")).read_bytes()
                                    for n in ("local", "enroll", "votes")]
            row, = [r for r in report if (r["source"], r["mask"]) == (s, m)]
            add(s, local, enroll, votes, f"source {s}, mask {m}", row)
        add(s, local, enroll, votes[::-1], "reversed bytes")
        add(s, local, enroll, votes[258:], "only two")
        add(s, local, enroll, votes[:129]*2+votes[258:], "repeated slot")
        add(s, local, enroll, flip(votes, 129+1), "one invalid initial signature of four")
        add(s, local, enroll, flip(votes, 65), "one invalid final signature of four")
        add(s, local, enroll, votes+b"!", "unconsumed vote byte")
        add(3-s, local, enroll, votes, "other withdrawal")
        add(s, local, enroll, bytes([5])+votes[1:], "issuer as witness")
        add(s, local, flip(enroll, 293), votes, "device signature")
        add(s, local, flip(enroll, 82), votes, "different challenge")
        add(s, local, flip(enroll, 13), votes, "different link type")
        add(s, local, enroll[294:]+enroll[:294], votes, "rotated enrollment")
        add(s, local, enroll[:-1], votes, "short enrollment")
        add(s, flip(local, 184), enroll, votes, "changed pin")
        add(s, local[:56]+local[88:120]+local[88:], enroll, votes, "repeated witness")
        add(s, local[:36]+bytes(20)+local[56:], enroll, votes, "zero registry")
        add(s, local, enroll, votes[129:]+votes[:129], "reordered full quorum", row)

    raw = encode(dict(schema="BOOTSTRAP-007/requests/1", cases=queries))
    solution = dict(schema="BOOTSTRAP-007/answers/1", requests_sha256=sha256(raw).hexdigest(),
                    answers=answers)
    template = dict(solution, answers=[dict.fromkeys(a, "") | {"id": a["id"]} for a in answers])
    require(len(queries) == 44, "exercise count")
    return {"manual.md": (HERE/"manual.md").read_bytes(), "requests.json": raw,
            "answer-template.json": encode(template)}, encode(solution), notes


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: exercise7.py NEW_DIRECTORY")
    root = Path(sys.argv[1])
    root.mkdir(mode=0o700)
    files, expected, labels = generate()
    for name, body in files.items():
        (root/name).write_bytes(body)
    (root/"SHA256SUMS.txt").write_text("".join(f"{digest(v)}  {k}\n" for k,v in sorted(files.items())))
    print(digest(files["requests.json"]), digest(expected))
