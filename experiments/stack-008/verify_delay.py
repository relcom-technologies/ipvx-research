"""Offline STACK-008 evidence. No sockets or device secrets."""
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "stack-006"))
from verify_duplex import review_full, unique, need

BINARY = "217fae77c47ccb822687735af0b8a4c730917b8feb46e17a761cb65e53782f3e"
REPEAT = "b1cae013df7d4894ae0356fc737b2f36876cba45fc65546ab446e0bfb8ff7f99"
ASSIGNMENTS = (("carrier", 8193), ("silent", 8193), ("silent", 1000000))


def review(r, boot, data):
    need((r["fault"], r["bytes"]) in ASSIGNMENTS and r["early"] is False
         and r["source_nft"] == 1 and r["languages"]["3"] == "python", "assignment")
    p, a = r["actors"]["3"], r["actors"]["1"]
    held, retry, released = (p[k] for k in ("held_us", "duplicate_us", "released_us"))
    need(all(type(v) is int for v in (held, retry, released))
         and 0 <= held <= retry <= released <= a["first_us"]
         and 999000 <= retry < 2000000, "delayed sequence")
    result = review_full(r, boot, data, window=True, mode="delayed",
                         schedule="STACK-008", binary=REPEAT if r["bytes"] == 1000000 else BINARY)
    return dict(result, held_us=released-held, duplicate_receipts=1)


def verify(directory, reports_only=False):
    def read(name, limit):
        with (directory / name).open("rb") as f:
            raw = f.read(limit+1)
        need(len(raw) <= limit, "evidence size")
        return raw
    report = json.loads(read("report.json", 65536), object_pairs_hook=unique)
    need(directory.name == f'{report["fault"]}-{report["bytes"]}', "assignment label")
    partial = reports_only and report["bytes"] == 1000000
    return review(report, read("boot.pcap", 28000),
                  None if partial else read("transfer.pcap", 40000000))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: verify_delay.py TRIAL_DIRECTORY")
    print(json.dumps(verify(Path(sys.argv[1])), indent=2))
