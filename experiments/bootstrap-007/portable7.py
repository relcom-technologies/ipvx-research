"""Verify the ten prebuilt sets in a clean operator kit with Go and Python stdlib."""
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from rehearse import MASKS, digest, flip, invoke, require, selected


def review(tool):
    summary = json.loads((HERE/"review.json").read_bytes())
    records = summary["records"]
    require([(r["source"], r["mask"]) for r in records] ==
            [(s, m) for s in (1, 2) for m in MASKS], "test order")
    for record in records:
        source, mask = record["source"], record["mask"]
        folder = HERE/"evidence"/f"{source}-{mask}"
        names = {"source.txt", "roster.bin", "local.bin", "enroll.bin", "votes.bin", "boot.pcap"}
        require(set(p.name for p in folder.iterdir()) == names == record["sha256"].keys(), "inventory")
        values = {n: (folder/n).read_bytes() for n in names}
        require(all(digest(raw) == record["sha256"][n] for n,raw in values.items()), "file digest")
        require(values["source.txt"] == f"{source}\n".encode(), "source")
        local = values["local.bin"]
        roster = ("roster", local[4:36].hex(), local[36:56].hex())
        require(invoke(tool, roster, values["roster.bin"]) == local, "pins")
        votes = values["votes.bin"]
        require(list(votes[::129]) == list(reversed(selected(mask))), "votes")
        capture = values["boot.pcap"]
        payload = local+values["enroll.bin"]+votes
        require(invoke(tool, ("assemble", source), payload) == capture, "assembly")
        invoke(tool, ("assemble", source), flip(payload), reject=True)
        args = ("check", source, digest(local))
        got = json.loads(invoke(tool, args, local+capture))
        require(got == {k: record[k] for k in ("profile", "initial", "final")}, "identities")
        invoke(tool, args, local+flip(capture), reject=True)
    return dict(records=len(records), signature_refusals=len(records),
                changed_capture_refusals=len(records), independent_operators_established=False)


if __name__ == "__main__":
    if len(sys.argv) != 2 or not Path(sys.argv[1]).is_absolute():
        sys.exit("usage: portable7.py ABSOLUTE_BINARY")
    print(json.dumps(review(Path(sys.argv[1])), sort_keys=True))
