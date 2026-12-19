"""Cross-check a local STACK-013 report and its nine Ethernet captures."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from packet_check import A, S, B, PATTERNS, active, check, mac, verify_packets
from links import PAIRS, name

BASELINE = "2a4b48f248ffefea041a3409fd9f5f62d332f913f89142f4e63a0a8f1bd71415"


def unique(pairs):
    check(len(dict(pairs)) == len(pairs), "duplicate key")
    return dict(pairs)


def exact(left, right, reason):
    def canonical(v):
        return json.dumps(v, allow_nan=False, sort_keys=True, separators=(",", ":"))
    check(canonical(left) == canonical(right), reason)


def decisions():
    raw = (HERE.parent/"stack-012"/"evidence"/"results.json").read_bytes()
    check(sha256(raw).hexdigest() == BASELINE, "original observations")
    rows = {r["case"]: r for r in json.loads(raw)}
    rows["limit"] = dict(case="limit", checked_admissions=1, checked_sends=1, sent_bytes=1027,
                         observations=[dict(action="forward", ingress=1027, egress=1027, delivered=True)])
    rows["late"] = dict(case="late", checked_admissions=1, checked_sends=0, sent_bytes=0,
                        observations=[dict(action="block", phase="late", egress=0,
                                           ticket=True, ingress=False, code="EXPIRED")])
    return rows


def expected(case, raw, decision):
    packets = verify_packets(raw, case)
    row = account(packets, raw, decision)
    check(row["link_deltas"][name(S, B)][1]-len(packets[3])-len(packets[5]) == decision["sent_bytes"],
          "outgoing DATA bytes")
    return row


def account(packets, raw, decision):
    nodes = {mac(n): n for n in (A, B, S)}
    kinds = Counter()
    count, size = Counter(), Counter()
    for data in packets:
        src, dst = nodes[data[6:12]], nodes.get(data[:6])
        if dst is None:
            check(data[:6] == b"\xff"*6 and data[20] == 1 and src == S, "unexpected broadcast")
            dst = A if not count else B
        check((src, dst) in PAIRS, "unexpected path")
        count[src, dst] += 1
        size[src, dst] += len(data)
        kinds[str(data[20])] += 1
    links = {name(a, b): [count[a, b], size[a, b], count[b, a], size[b, a], 0, 0]
             for a, b in PAIRS}
    return dict(decisions=decision, sha256=sha256(raw).hexdigest(), frames=len(packets),
                octets=sum(size.values()), link_deltas=links, c99_kinds=dict(kinds))


def verify(folder, worker):
    check(worker in ("python", "go"), "unknown worker")
    file = folder/"report.json"
    check(file.stat().st_size <= 65536, "report size")
    report = json.loads(file.read_bytes(), object_pairs_hook=unique)
    port = report["port_sha256"]
    check(type(port) is str and len(port) == 64 and bytes.fromhex(port).hex() == port and
          any(bytes.fromhex(port)), "worker digest")
    if worker == "python":
        actual = (HERE.parent/"bootstrap-006"/"recovery_worker.py").read_bytes()
        check(port == sha256(actual).hexdigest(), "worker revision")
    target = dict(worker=worker, port_sha256=port, profile=active().profile.hex(),
                  links_removed=True, no_ip=True, independent_operators=False,
                  live_finality=False, cases={})
    baseline = decisions()
    for case in PATTERNS:
        path = folder/(case+".pcap")
        check(path.stat().st_size <= 32768, "capture size")
        target["cases"][case] = expected(case, path.read_bytes(), baseline[case])
    exact(report, target, "capture or report mismatch")
    rows = list(target["cases"].values())
    return dict(worker=worker, cases=len(rows), frames=sum(r["frames"] for r in rows),
                octets=sum(r["octets"] for r in rows),
                admitted=sum(r["decisions"]["checked_admissions"] for r in rows),
                delivered=sum(r["decisions"]["checked_sends"] for r in rows),
                delivered_frame_bytes=sum(r["decisions"]["sent_bytes"] for r in rows))


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: verify_gate.py DIRECTORY python|go")
    print(json.dumps(verify(Path(sys.argv[1]), sys.argv[2]), sort_keys=True))
