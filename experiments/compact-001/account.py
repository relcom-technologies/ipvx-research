"""COMPACT-001 accounting on already authenticated STACK-007 captures.

No compact records are sent. The final denied probe stays full. The
calculation retains original Ethernet headers for equal byte accounting.
"""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE),str(HERE.parent/"stack-006")]
from verify_duplex import PROFILE, check, need, records, unique
from bcp.wire import decode_ethernet, digest
from compact import Context

BASE = HERE.parent/"stack-007"/"evidence"
DOMAIN = b"IPvX/COMPACT-001/pcap\0"


def account(directory, large=None):
    report = json.loads((directory/"report.json").read_bytes(), object_pairs_hook=unique)
    boot = (directory/"boot.pcap").read_bytes()
    path = directory if report["bytes"] == 8193 or large is None else large/directory.name
    with (path/"transfer.pcap").open("rb") as f:
        data = f.read(40000001)
    need(len(data) <= 40000000, "capture bound")
    verified = check(report, boot, data, window=True)
    need(verified["data_verified"], "full replay required")
    frames, stamps = records(data, report["full_frames"])
    need(stamps[-1][0]-stamps[0][0] < 300, "context lifetime")
    contexts = {}
    totals = dict(control=0, setup=0, data=0, receipts=0, denied=0)
    encoded = 0
    trace = sha256(DOMAIN)
    for i, raw in enumerate(frames):
        kind = raw[20]
        payload = raw[14:]
        if kind <= 4:
            category = "control"
        elif not report["early"] and i == len(frames)-1:
            need(kind == 5, "unexpected final probe")
            category = "denied"
        else:
            need(kind in (5,6), "unsupported application packet")
            frame = decode_ethernet(raw,PROFILE)[2]
            candidate = Context.from_frame(frame)
            key = raw[:12],candidate.identity
            if key not in contexts:
                need(len(contexts) < 64, "context limit")
                contexts[key] = candidate
                category = "setup"
            else:
                ctx = contexts[key]
                payload = ctx.pack(payload)
                need(ctx.expand(payload) == raw[14:], "round trip")
                category = "data" if kind == 5 else "receipts"
                encoded += 1
        length = 14+len(payload)
        totals[category] += length
        trace.update(length.to_bytes(2,"big")+raw[:14]+payload)
    observed = report["ethernet_octets"]
    estimate = sum(totals.values())
    need(observed-estimate == encoded*600, "two-hop accounting")
    return dict(pcap_sha256=digest(data).hex(), frames=len(frames),
                observed=observed, estimate=estimate, contexts=len(contexts),
                encoded=encoded, octets=totals, trace_sha256=trace.hexdigest())


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: account.py EXTRACTED_LARGE_EVIDENCE_DIRECTORY")
    paths = sorted(p for p in BASE.iterdir() if p.is_dir())
    need(len(paths)==20, "incomplete matrix")
    print(json.dumps({p.name:account(p,Path(sys.argv[1])) for p in paths},indent=2,sort_keys=True))
