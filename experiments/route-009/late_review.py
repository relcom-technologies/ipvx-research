"""Data-only replay of one delayed ROUTE-009 delivery, including the actual arrival time."""
from collections import Counter
from contextlib import closing
from copy import copy
from functools import partial
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from late_queue import CASES, KINDS, PAIR, SCHEMA, mesh, port, reference
from profile8 import FAIL, PEERS, PROFILE, best, canonical, check, elapsed, view
from eight_protocol import Confirmation
from seven_protocol import verify
from six_protocol import lookup
from bcp.journal import Journal
from bcp.wire import decode_ethernet, digest
from capture_reader import bounded, document


class Delayed(Confirmation):
    """Like the public recovery reader, with a single late response and no omissions."""

    def __init__(self, *args, case, key, **kwargs):
        super().__init__(*args, losses=set(), **kwargs)
        self.case, self.key = case, key

    def authenticate_late(self, raw, us):
        # The older signed exchange is still within its own lifetime. Check
        # it with BCP at the *actual* clock in a disposable copy. The new
        # attempt or session, cache, journal and floors remain authoritative.
        core = self.core
        with closing(Journal()) as journal:
            core.journal.db.backup(journal.db)
            observer = copy(core)
            observer.journal = journal
            for name in ("_sessions", "_floors", "_routes", "_hellos", "_confirms", "_challenges"):
                setattr(observer, name, getattr(core, name).copy())
            decision = observer.receive(raw, **elapsed(us))
            # Charge the input exactly once, including when it is superseded.
            core._last_monotonic = observer._last_monotonic
            core._control_at = observer._control_at
            core._control_tokens = observer._control_tokens
        kind = KINDS[self.case.reply]
        check(decision.frame.kind == kind and
              decision.action == {2: "CONFIRM_SESSION", 3: "ADMIT_SESSION"}[kind], "late proof")
        return decision.frame.fields

    def event(self, us, op, args, wires):
        case = self.case
        if self.node == case.receiver and us == case.arrival:
            peer = 20-self.node
            check(args == [peer, self.key], "late event binding")
            if op == "superseded":
                check(self.pending == (op, peer, self.key), "missing late input")
                self.pending = None
                return
            check(op == "rx" and self.pending is None and not self.first_batch
                  and self.return_due is None, "unexpected late arrival")
            fields = self.authenticate_late(lookup(self.node, *args, wires), us)
            # The next HELLO must already have replaced this nonce. In the
            # pending case its matching response has not yet been accepted.
            phase = KINDS[case.reply]-1 if case.phase == "pending" else 3
            check(self.handshakes.get(peer) == (case.initiator, phase)
                  and self.nonces[peer] != fields["initiator_nonce"]
                  and self.sessions.get(peer) != fields["session"], "not superseded")
            self.pending = ("superseded", peer, self.key)
            return
        super().event(us, op, args, wires)


def link(case, rows, wires):
    """Require one rescheduled delivery and the correct session on all subsequent hops."""
    initiator, responder = case.initiator, 20-case.initiator
    expected = case.normal-100, 20-case.receiver, KINDS[case.reply]
    delayed, hello, challenges, confirms, short, packets = [], [], [], [], [], []
    for sender in PAIR:
        receiver = 20-sender
        incoming = rows[receiver]["events"]
        for e in rows[sender]["events"]:
            if e[0] < 20_100_500 or e[1:3] != ["tx", receiver]:
                continue
            at, key = e[0], e[3]
            frame = decode_ethernet(wires[key], PROFILE)[2]
            k, f = frame.kind, frame.fields
            arrival = at + 100
            if (at, sender, k) == expected:
                delayed.append(key)
                arrival = case.arrival
            check([rx for rx in incoming if rx[1:4] == ["rx", sender, key]] ==
                  [[arrival, "rx", sender, key]], "delivery time or multiplicity")
            if k == 1 and sender == initiator:
                hello.append((at, f["nonce"]))
            elif k == 2:
                check(sender == responder, "challenge direction")
                challenges.append((at, f))
            elif k == 3:
                check(sender == initiator, "confirm direction")
                confirms.append((at, f["session"]))
            elif k == 4 and len(f["path"]) == 1:
                short.append((at, sender, f["session"], f["sequence"]))
            elif k in (5, 6):
                packets.append((at, sender, k, f["session"]))

    check(len(delayed) == 1 and [t for t, _ in hello] == [20_500_500, 23_700_500]
          and [t for t, _ in challenges] == [20_500_600, 23_700_600], "attempt schedule")
    old, new = (f["session"] for _, f in challenges)
    check(old != new and hello[0][1] != hello[1][1] and
          [f["initiator_nonce"] for _, f in challenges] == [nonce for _, nonce in hello],
          "attempt identity")
    prior = [(20_500_700, old)] if case.reply == "confirm" else []
    check(confirms == prior+[(23_700_700, new)]
          and short == [(23_700_800, responder, new, 1)], "current CONFIRM or return")
    check(all(sid == new and t > 23_700_900 for t, _, _, sid in packets)
          and Counter((n, k) for _, n, k, _ in packets) ==
          {(n, k): 1 for n in PAIR for k in (5, 6)}, "transit on current session")
    if case.phase == "forwarding":
        check(all({n for t, n, _, _ in packets if (t < case.arrival) == before} == set(PAIR)
                  for before in (True, False)), "traffic missing before or after late reply")
    return delayed[0], new


def review(case, data, control):
    check(set(data) == {"schema", "mode", "schedule", "nodes", "roster", "controls", "frames", "events"}
          and data["schema"] == SCHEMA and data["schedule"] == case.label
          and data["mode"] == case.mode and canonical(data["nodes"]) == canonical(PAIR), "wrong case")
    check(type(data["frames"]) is list and len(data["frames"]) <= 1200
          and type(data["events"]) is list and len(data["events"]) == len(PEERS)
          and all(type(row) is list and len(row) <= 1024 for row in data["events"]), "size")
    state = view(data["roster"])
    wires = {}
    for value in data["frames"]:
        raw = port.wire(value)
        key = digest(raw).hex()
        check(key not in wires, "repeated frame")
        wires[key] = raw
    rows = {n: dict(events=events, restart=n in FAIL[case.mode])
            for n, events in zip(PEERS, data["events"], strict=True)}
    key, current = link(case, rows, wires)
    late = [[n, *e] for n in PEERS for e in rows[n]["events"] if e[1] in ("superseded", "loss")]
    check(late == [[case.receiver, case.arrival, "superseded", 20-case.receiver, key]], "late disposition")
    samples, baseline = control
    check(canonical(samples) == canonical(data["controls"]), "different participant observations")
    local = [s for s in samples if s[0] == case.receiver]
    i, = [j for j, s in enumerate(local) if s[1] == case.arrival]
    check(i and local[i][2:4] == ["rx", 20-case.receiver] and local[i-1][4:] == local[i][4:],
          "late input changed readiness or probes")
    final = {}
    probes = verify(state, rows, wires, recovery=partial(Delayed, case=case, key=key, final=final))
    check(probes == len(final) == (6 if case.mode == "cross" else 4)
          and final[7, 13] == final[13, 7] == current
          and all(final[b, a] == sid for (a, b), sid in final.items()), "final session disagreement")
    for n in (1, 2):
        history = rows[n]["events"]
        for kind, first in ((5, 0), (6, 1)):
            check([tuple(e[4:]) for e in history if e[1] == "choose" and e[3] == kind]
                  == [best(case.mode, n, j) for j in range(first, 4)], "route choices")
            check(Counter(e[2] for e in history if e[1] == "deliver" and e[3] == kind)
                  == Counter([1, 2, 3]), "incomplete endpoint exchange")
    trace = canonical(mesh.trace(rows, wires))
    check(trace == canonical(baseline), "different frame or event history")
    return dict(frames=len(wires), events=sum(map(len, data["events"])), samples=len(samples),
                trace=digest(trace).hex(), readiness=digest(canonical(samples)).hex())


def read(path):
    raw = bounded(path, port.LIMIT)
    data = document(raw)
    check(raw == canonical(data)+b"\n", "noncanonical evidence")
    return data, digest(raw).hex()


def series(root, *, individual=False):
    """Review one supplied placement or both project sets without starting participants."""
    folders = {"pair": root} if individual else {f"javascript-{n}": root/f"javascript-{n}" for n in PAIR}
    if not individual:
        check(root.is_dir() and not root.is_symlink() and
              {p.name for p in root.iterdir()} == set(folders), "placements")
    for folder in folders.values():
        check(folder.is_dir() and not folder.is_symlink() and
              {p.name for p in folder.iterdir()} == {c.label+".json" for c in CASES}, "case inventory")
    seen, histories, hashes = set(), {}, {}
    total = Counter()
    for case in CASES:
        control = reference(case)
        for placement, folder in folders.items():
            label = f"{placement}/{case.label}"
            data, hashes[label] = read(folder/(case.label+".json"))
            result = review(case, data, control)
            port.register_once(seen, data["roster"])
            check(histories.setdefault(case.label, result) == result, "placement mismatch")
            total.update({k: result[k] for k in ("samples", "events", "frames")})
            total.update(trials=1, superseded=1,
                         exchanges=sum(e[1] == "deliver" and e[3] == 6
                                       for row in data["events"][:2] for e in row))
    size = len(folders)
    check(len(seen) == 1512*size and total["trials"] == 18*size and total["exchanges"] == 108*size,
          "incomplete delayed series")
    return dict(observed=dict(total, keys=len(seen)), schedules=histories, evidence=hashes)


def verify_series(root, *, individual=False):
    report = series(root, individual=individual)
    expected = document(bounded(HERE/"late-results.json", 65536))
    if individual:
        expected["observed"] = {k: v//2 for k, v in expected["observed"].items()}
    for key in ("observed", "schedules"):
        check(canonical(report[key]) == canonical(expected[key]), "reference difference")
    return report


if __name__ == "__main__":
    individual = len(sys.argv) == 3 and sys.argv[1] == "--placement"
    check(individual or (len(sys.argv) in (2, 3) and sys.argv[2:] in ([], ["--recorded"])),
          "usage: late_review.py --placement DIRECTORY or late_review.py DIRECTORY [--recorded]")
    report = verify_series(Path(sys.argv[2 if individual else 1]), individual=individual)
    if not individual and sys.argv[2:]:
        original = document(bounded(HERE/"late-results.json", 65536))
        check(report["evidence"] == original["evidence"], "wrong original files")
    print(canonical(report).decode("ascii"))
