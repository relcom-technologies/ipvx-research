"""Audit mixed-language test captures without executing either live actor."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"bootstrap-002"))
from verify_boot import check_both, require, unique
from replay import public_state, verify_endpoints

SIZES = (8193, 1000000)
GO_SHA256 = "08a279e9dee1c284d28b578386060f85f35a73fc96a7406c0792b8c6f2530a95"


def read(path, limit):
    with path.open("rb") as f:
        raw = f.read(limit+1)
    require(len(raw) <= limit, "evidence too large")
    return raw


def summary(report):
    size, src, dst = report["bytes"], report["source_nft"], report["destination_nft"]
    require(type(size) is int and size in SIZES and type(src) is type(dst) is int
            and src in (1, 2) and dst == 3-src, "trial")
    roles = report["actors"]
    require(roles in ({"1":"go","2":"python","3":"go","4":"python"},
                      {"1":"go","2":"python","3":"python","4":"go"}), "role placement")
    require(report["independent_operators"] is False and report["live_finality"] is False
            and report["links_removed"] is True and report["primary_stopped"] is True
            and report["compact"] is False and report["compact_records"] == 0, "test scope")
    # Compiler and platform changes can yield a different binary. The
    # published matrix pins the observed hash in a separate test.
    binary = bytes.fromhex(report["go_binary_sha256"])
    require(len(binary) == 32 and any(binary), "binary hash")
    expected = {}
    for n in range(1, 5):
        target = 3-n if n in (1,2) else None
        rows = [dict(height=1, digest=report["initial_checkpoint"], resolved=target)]
        if n != 3:
            rows.append(dict(height=2, digest=report["final_checkpoint"], resolved=target))
        expected[str(n)] = rows
    require(report["installed"] == expected, "installed checkpoints")
    chunks = (size+127)//128
    frames = chunks*4+23
    lost = report["dropped_receipt"]
    retry = report["alternate_retry"]
    require(lost["at_chunk"] == (36 if size == 8193 else 3908)
            and lost["message"] == retry["message"] and lost["packet"] != retry["packet"], "retry")
    require(report["completed_receipts"] == report["new_deliveries"] == chunks and report["duplicates"] == 1
            and report["relay_after_withdrawal"] == "POLICY_DENIED"
            and report["source_after_withdrawal"] == "NO_AUTHORIZED_ROUTE", "outcome")
    require(report["full_frames"] == frames and report["bootstrap"]["frames"] == 15
            and report["c99_kinds"] == {"1":4,"2":4,"3":4,"4":8,"5":2*chunks+3,"6":2*chunks},
            "reported frame totals")
    return dict(sender=roles[str(src)], primary=roles["3"], alternate=roles["4"],
                size=size, frames=frames, delivered=chunks)


def verify_report(report):
    """Report only. No capture, sequence or ciphertext checks."""
    result = summary(report)
    src, dst = report["source_nft"], report["destination_nft"]
    state = public_state(report, src, dst)
    records = list(verify_endpoints(report, state, src, dst, result["size"]))
    require(len(records) == result["delivered"]
            and records[report["dropped_receipt"]["at_chunk"]-1][0].hex()
            == report["dropped_receipt"]["message"], "signed object")
    return dict(result, captures_verified=False)


def check(report, boot, data):
    result = summary(report)
    replayed = check_both(report, boot, data, expected_bytes=result["size"])
    return dict(result, captures_verified=True, replay=replayed,
                language_attribution_verified=False, live_finality=False)


def verify(folder):
    report = json.loads(read(folder/"report.json",65536), object_pairs_hook=unique)
    cap = 440000 if report["bytes"] == SIZES[0] else 40000000
    return check(report, read(folder/"boot.pcap",24000), read(folder/"transfer.pcap",cap))


if __name__ == "__main__":
    if len(sys.argv)!=2:
        sys.exit("usage: verify_mixed.py EVIDENCE_DIRECTORY")
    print(json.dumps(verify(Path(sys.argv[1])),indent=2))
