"""Offline review of autonomous sender-initiated route rounds."""
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "stack-006"))
from verify_duplex import R, S, records, review_full, need, unique

BINARY = "a000e3ef274887ea3f11c300ed8a3d5e89fc0c65a1e2b51455907c1f744b590d"
CASES = (
    "a-r-carrier-8193", "b-s-silent-8193", "a-s-silent-8193", "b-r-carrier-8193",
    "a-r-carrier-1000000", "b-s-silent-1000000",
)


def rows(value, low, high):
    need(type(value) is list and low <= len(value) <= high, "event count")
    for row in value:
        need(type(row) is list and len(row) == 4 and type(row[0]) is int and row[0] in (1, 2)
             and all(type(v) is int and 0 <= v < 60000 for v in row), "event row")
    need(value == sorted(value), "timer order")
    return value


def timeline(r):
    a = r["actors"][str(r["source_nft"])]
    rounds = rows(a["timed_rounds"], 6, 40)
    idle = rows(a["idle"], 2, 2)
    chunks = (r["bytes"]+127)//128
    k = chunks//2
    origin = a["timed_origin"]
    need(type(origin) is int and 0 <= a["ready_us"]-1000*origin < 350000, "new timer origin")
    positions, delays = [[], []], []
    for phase, base, stop, end, start, finish in (
            (1, 0, k-24, k, 0, a["first_us"]//1000),
            (2, k+8, k+16, chunks, origin, a["complete_us"]//1000)):
        h, pos, begin, resume = idle[phase-1]
        need((h, pos) == (phase, stop) and start <= begin < resume <= finish
             and 5400 <= resume-begin <= 5750, "workload interval")
        due, held = start+1500, 0
        for height, prefix, sent, accepted in rounds:
            if height != phase:
                continue
            need(base <= prefix < end and due <= sent <= accepted <= min(finish, due+350),
                 "renewal deadline")
            if begin <= sent and accepted <= resume:
                need(prefix == stop, "progress during pause")
                held += 1
            if prefix < stop:
                need(accepted <= begin, "early prefix")
            if prefix > stop:
                need(sent >= resume, "late prefix")
            positions[phase-1].append(prefix)
            delays.append(accepted-due)
            due = accepted+1500
        need(held >= 3 and finish <= due+350, "missed round")
    return positions, max(delays)


def check_observations(r, data, positions):
    frames, stamps = records(data, r["full_frames"])
    src = r["source_nft"]
    origin = r["activation_ns"]//1000
    ticks = [s*1000000+us-origin for s, us in stamps]
    # Setup is synchronous. The second phase starts with six handshake
    # frames and four advertisements, before the next DATA can be sent.
    split = 20 + 4*(r["loss_chunk"]-1) + 48 + 8*len(positions[0])
    a = r["actors"][str(src)]
    gaps = []
    for phase, relay, start, stop, base in ((1, R, 20, split, 0),
                                         (2, S, split, len(frames)-1, r["loss_chunk"]+7)):
        lane = [(f[20], t) for f,t in zip(frames[start:stop], ticks[start:stop], strict=True)
                if f[11] == src and f[5] == relay]
        if phase == 2:
            need([kind for kind, _ in lane[:2]] == [2, 4], "new session origin")
            lane = lane[2:]
        outgoing = [t for kind,t in lane if kind == 5]
        prefix = a["idle"][phase-1][1]-base
        need(0 < prefix < len(outgoing), "missing pause boundary")
        gap = outgoing[prefix]-outgoing[prefix-1]
        need(gap >= 5000000, "short observed pause")
        gaps.append(gap)
        attempts = [t for kind,t in lane if kind == 4]
        clocks = [row for row in a["timed_rounds"] if row[0] == phase]
        need(len(attempts) == len(clocks), "missing timed frames")
        for t, (_, _, sent, accepted) in zip(attempts, clocks, strict=True):
            need(sent*1000-1 <= t <= (accepted+350)*1000, "timer and capture")
        # A fresh route must actually be visible during the gap. A tick
        # count in a report alone cannot certify this.
        need(sum(outgoing[prefix-1] <= t <= outgoing[prefix] for t in attempts) >= 3,
             "missing renewal during application pause")
    return gaps


def review(r, boot, data, *, local=None, binary=BINARY, rotating_issuer=None):
    need(r["source_nft"] in (1,2) and r["bytes"] in (8193,1000000)
         and r["early"] is False, "scope")
    positions, late = timeline(r)
    schedule = "STACK-009" if local is None else "STACK-010"
    if rotating_issuer is not None:
        schedule = "STACK-011"
    result = review_full(r, boot, data, window=True, mode=None, schedule=schedule,
                         binary=binary, timed=positions, local=local, rotating_issuer=rotating_issuer)
    if data is not None:
        result["observed_gaps_us"] = check_observations(r, data, positions)
    return dict(result, rounds_by_phase=list(map(len, positions)), max_lateness_ms=late)


def assignment(directory, report):
    need(type(report["source_nft"]) is int and report["source_nft"] in (1, 2), "source")
    src = "ab"[report["source_nft"]-1]
    relay = "r" if report["languages"]["3"] == "go" else "s"
    label = "-".join((src, relay, report["fault"], str(report["bytes"])))
    need(label in CASES and directory.name == label, "assignment")


def verify(directory, reports_only=False):
    def read(name, limit):
        with (directory/name).open("rb") as f:
            data = f.read(limit+1)
        need(len(data) <= limit, "evidence size")
        return data
    report = json.loads(read("report.json", 65536), object_pairs_hook=unique)
    assignment(directory, report)
    partial = report["bytes"] == 1000000 and reports_only
    return review(report, read("boot.pcap", 28000),
                  None if partial else read("transfer.pcap", 40000000))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: verify_timed.py TRIAL_DIRECTORY")
    print(json.dumps(verify(Path(sys.argv[1])), indent=2))
