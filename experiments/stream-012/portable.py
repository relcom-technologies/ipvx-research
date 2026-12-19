"""Export just the two clocks, public labels and capture references for STREAM-012."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import audit12


def trial(sender, case):
    folder = HERE/"evidence"
    audit12.read(folder, sender, case)
    stem = f"{sender}-{case}"
    row = audit12.document(audit12.bounded(folder/(stem+".json"), 128*1024))
    capture = stem+".pcap"
    digest = sha256(audit12.bounded(folder/capture, 499_999)).hexdigest()
    timing = row["timing"]
    return dict(sender=sender, case=case, label=row["label"], capture=capture, sha256=digest,
                stopped_us=timing["stopped"], renewed_us=timing["renewed"],
                finished_us=timing["finished"], exit_us=row["exit_us"],
                sender_clock=[[e["at"], e["seen"]] for e in timing["events"]],
                receiver_clock=[[sent, payload.get("at"), seen]
                                for sent, seen, payload in row["receiver"]])


def encode():
    trials = [trial(sender, case) for sender in ("python", "go") for case in audit12.CASES]
    if len({t["label"] for t in trials}) != len(trials):
        raise ValueError("repeated run label")
    obj = dict(schema="STREAM-012/replay/1", trials=trials)
    return (json.dumps(obj, sort_keys=True, separators=(",", ":"))+"\n").encode("ascii")


if __name__ == "__main__":
    sys.stdout.buffer.write(encode())
