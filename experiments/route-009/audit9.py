"""Verify one local Ethernet tar or a complete ROUTE-009 set, offline."""
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from ethernet import CASES, Router, parameters
from attempts import Attempts
from profile8 import ATTEMPTS, HALT, PROFILE, best, check
from audit6 import capture, identity
from audit8 import direct, schedule
from capture_replay import replay_handshakes
from nine_protocol import placement, verify
from bcp.wire import decode_ethernet


# Resolve by filename because ROUTE-003 and ROUTE-005 both ship unpack.py.
_spec = spec_from_file_location("unpack5", HERE.parent/"route-005/unpack.py")
_archive = module_from_spec(_spec)
_spec.loader.exec_module(_archive)
unpack = _archive.unpack


def delayed(rows, wires, traffic, case):
    mode, kind, phase, receiver, peer = parameters(case)
    markers = [(n, event) for n, row in rows.items() for event in row["events"]
               if event[1] in ("defer", "resume", "superseded", "loss")]
    check([(n, e[1]) for n, e in markers] == [(receiver, role) for role in
          ("defer", "resume", "superseded")], "delay coverage")
    (_, start), (_, resume), (_, end) = markers
    check(start[2:] == resume[2:] == end[2:] and start[2] == peer, "delay port or digest")
    key = start[3]
    frame = decode_ethernet(wires[key], PROFILE)[2]
    check(frame.kind == kind, "delay kind")
    events = rows[receiver]["events"]
    pending, current = placement(events, wires, receiver, peer, key, kind)
    check(pending == (phase == "pending"), "different presentation phase")
    rx = events[events.index(start)-1]
    check(rx[1:] == ["rx", peer, key] and HALT <= rx[0] <= start[0] < resume[0] <= end[0],
          "delay chronology")

    # Bind the original and the replacement by the initiating nonce, not by time alone.
    initiator = 13 if mode == "passive" else 7
    path = (initiator, 20-initiator)
    hellos = [(tx, f.fields["nonce"]) for a, b, tx, _, _, f in traffic
              if tx >= HALT and (a, b) == path and f.kind == 1]
    check(len(hellos) == 2 and hellos[0][1] == frame.fields["initiator_nonce"]
          and hellos[1][1] == current["initiator_nonce"] and hellos[0][1] != hellos[1][1]
          and hellos[0][0] <= rx[0] < hellos[1][0] <= resume[0] < hellos[0][0]+5_000_000,
          "attempt window")
    sid = current["session"]
    expected = {(a, 20-a, k) for a in path for k in (5, 6)}
    forwarded = set()
    proof = None
    for a, b, tx, arrived, action, packet in traffic:
        if tx < HALT or {a, b} != {7, 13}:
            continue
        if direct(packet):
            check(proof is None and (b, a) == path and packet.fields["session"] == sid
                  and action is None, "return route")
            proof = arrived
        if packet.kind in (5, 6):
            hop = a, b, packet.kind
            check(proof is not None and tx >= max(end[0], proof) and hop not in forwarded
                  and action is None and packet.fields["session"] == sid, "wrong final session")
            forwarded.add(hop)
    check(forwarded == expected, "missing final hop")
    return (receiver, peer, key), dict(reply_sha256=key, rx_us=rx[0], resume_us=resume[0],
                                       wait_us=resume[0]-rx[0], proof_us=proof,
                                       decision_us=end[0]-resume[0], final_hops=len(forwarded),
                                       recovery_retries=len(hellos)-1)


def audit(directory, case, used, *, attempts_factory=Attempts):
    mode, kind, *_ = parameters(case)
    hashes = {}
    scope = dict(schema="ROUTE-009", failures=CASES)
    state, rows = identity(directory, case, hashes, used, domain=Router.domain, **scope)
    boots, wires, traffic, delays, kinds, octets = capture(
        directory, hashes, rows, case, state, select=lambda _, n, j: best(mode, n, j), **scope)
    metrics = schedule(mode, traffic, boots, deferred_kind=kind)
    metrics["all_retries"] = metrics.pop("retries")
    target, timing = delayed(rows, wires, traffic, case)
    probes = verify(state, rows, wires, *target)
    counts = replay_handshakes(state, rows, wires, deferred=target, attempts_factory=attempts_factory)
    check(counts["links"] == 52 and counts["loss"] == 0 and counts["superseded"] == 1,
          "candidate coverage")
    for n in (1, 2):
        for t, op, *args in rows[n]["events"]:
            if op == "deliver" and args[1] == 6:
                check(0 <= t-boots[n, 0]-ATTEMPTS[args[0]] <= 750_000, "receipt deadline")
    dropped = sum(f.kind == 4 and d == "drop" for *_, d, f in traffic)
    return dict(case=case, pcap_sha256=hashes["frames.pcap"], frames=len(wires), octets=octets,
                confirms=kinds["3"], advertisements=kinds["4"], outage_drops=dropped,
                stale_probes=probes, exchanges=len(delays), refusals=2*len(ATTEMPTS)-len(delays),
                round_trip_us=delays, handshake_replay=counts, **timing, **metrics)


def read(source, case, used, *, attempts_factory=Attempts):
    parameters(case)
    path = source/(case+".tar")
    check(path.is_file() and not path.is_symlink() and 0 < path.stat().st_size <= 2 << 20,
          "archive size or type")
    with tempfile.TemporaryDirectory() as temp:
        directory = Path(temp)/"trial"
        unpack(path, directory)
        result = audit(directory, case, used, attempts_factory=attempts_factory)
    result["archive_sha256"] = sha256(path.read_bytes()).hexdigest()
    return result


def series(source):
    used = set()
    check({p.name for p in source.glob("*.tar")} == {k+".tar" for k in CASES}, "trial coverage")
    results = [read(source, case, used) for case in CASES]
    check(len(used) == 84*len(CASES), "public key coverage")
    return dict(schema="ROUTE-009/ethernet/1", public_keys=len(used), trials=results)


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        sys.exit("usage: audit9.py DIRECTORY [CASE]")
    root = Path(sys.argv[1])
    data = read(root, sys.argv[2], set()) if len(sys.argv) == 3 else series(root)
    print(json.dumps(data, sort_keys=True, indent=2))
