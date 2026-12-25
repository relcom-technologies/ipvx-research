"""Exercise the local publication boundary on synthetic state. No live resources."""
from collections import Counter
from contextlib import ExitStack
from dataclasses import replace
from hashlib import sha256
import json
import math
import os
from pathlib import Path
import sys
from unittest.mock import patch

from adapters.bcp02.binding import Selection
from adapters.bcp02.codec import hx
from bcp.wire import Checkpoint, Reject, uint
from cadence import check
from freshness import SECOND, _ns
from integration.bcp02.tests.cycle_fixture import h
from lightclient.bcp02.tests.test_light import LightChain
from publication_budget import bench
from refresh_replay import archive
from state_pipe import PipePort, SIZE, publication_fds
from test_cycle_l import CumulativeCases, Registry
from window_delivery import MS, configure

UNAVAILABLE = "STATE_UNAVAILABLE"
DENIED = "POLICY_DENIED"
REVOKED = "KEY_REVOKED"


def path_result(view, path):
    """Select by direction, never by a fixture's choice of ordering."""
    def match(rules, a, b):
        matches = [r for r in rules.values() if (r.source, r.destination) == (a, b)]
        if len(matches) != 1:
            raise Reject(DENIED)
        return matches[0].rule, 1

    try:
        snap = view.packet
        connection = match(snap.connections, path[0], path[-1])
        edges = [match(snap.edges, a, b) for a, b in zip(path, path[1:])]
        cost = view.authorize_path(path, edges, connection=connection, traffic=0, size=208, max_hops=2)
        return f"OK/{cost}"
    except Reject as err:
        return err.code


def query(port, route, utc, cp):
    try:
        view = port.read(port.selection, now=utc, clock_trusted=True, packet_checkpoint=cp).view
    except Reject as err:
        return err.code, port._sequence, "-", "-"
    return "ACCEPT", port._sequence, path_result(view, route), path_result(view, route[::-1])


def hex_or_dash(data):
    return data.hex() if data else "-"


class Tape:
    """Capture the three public records and compare subscriber decisions."""
    def __init__(self, lab, kind="S"):
        self.lab = lab
        self.route = (1, 3, 2) if kind == "S" else (1, 2, 3)
        port = lab.ports["R"]
        ids = lab.scope
        fields = [lab.sender.public, port.binding.fingerprint, *(uint(n, 32) for n in ids.nfts),
                  *ids.edges, *ids.connections]
        self.lines = [" ".join([kind, *(v.hex() for v in fields)])]
        self.answers = []

    def request(self, cp=None, raw=None):
        lab = self.lab
        marker, = {os.pread(p.publication, 41, 0) for p in lab.ports.values()}
        self.lines.append(" ".join(["R", str(_ns(lab.monotonic())), str(_ns(lab.wall())),
                                    hex_or_dash(marker), hex_or_dash(raw), cp.encode().hex() if cp else "-"]))
        before = len(lab.batches)
        results = [query(p, self.route, lab.wall(), cp) for p in lab.ports.values()]
        check(len(set(results)) == 1 and len(lab.batches) == before, "disagreement or consumer lookup")
        self.answers.append(results[0])
        return results[0]

    def publish(self, *, pending=False, force=False):
        written = {}
        original = os.write

        def observe(fd, raw):
            n = original(fd, raw)
            if fd in self.lab.sender.outputs:
                check(fd not in written and n == SIZE, "record length")
                written[fd] = raw
                if pending:
                    check(self.request()[0] == UNAVAILABLE, "available during publication")
            return n

        with patch.object(os, "write", observe):
            point = self.lab.sender.poll(clock_trusted=True, barrier=force)
        check(len(written) == (0 if point is None else 3), "incomplete publication")
        check(len(set(written.values())) <= 1, "unequal records")
        return self.request(raw=next(iter(written.values()), None))


def four_windows():
    probes, verified, windows = archive()
    openings = {o["first_ready_ms"]: o for o in windows}
    with bench() as lab:
        configure(lab, verified)
        tape = Tape(lab)
        for probe in probes:
            start = probe["elapsed_ms"]
            lab.tick = start*MS
            lab.chain.syncing = False if probe["ready"] else {"busy": True}
            if start in openings:
                w = openings[start]
                lab.chain.head = w["window"]
                lab.head = lab.chain.points[lab.chain.head]
                lab.remaining = w["observed_elapsed_ms"]*MS
            lab.batches.clear()
            state, seq, fwd, rev = tape.publish()
            check(len(lab.batches) == (14 if start in openings else 1), "unexpected batch count")
            if not seq:
                check(state == UNAVAILABLE, "early state")
                continue
            check(state == "ACCEPT" and fwd.startswith("OK/") and rev.startswith("OK/"), "base paths")
            tape.request(lab.chain.points[1])
        check(Counter(a[0] for a in tape.answers) == {"ACCEPT": 435, UNAVAILABLE: 8, "STATE_STALE": 37},
              "four-window distribution")
        return tape.lines, tape.answers


def changes(data, permute):
    chain = Registry(data)
    if permute:
        s = chain.selection
        chain.selection = Selection(s.nfts[1:]+s.nfts[:1], s.edges[1:]+s.edges[:1], s.connections[::-1])
    with patch("publication_budget.Chain", return_value=chain), \
            patch("publication_budget.LightChain", return_value=chain), bench(age=1200) as lab:
        tape = Tape(lab, "T")
        for stage in range(1, 5):
            lab.tick = (stage-1)*5*SECOND
            chain.head = stage
            lab.head = chain.points[stage]
            latest = tape.publish(pending=True, force=stage > 1)
            first = tape.request(chain.points[1])
            expected = [("OK/2", "OK/2"), ("OK/2", DENIED), (DENIED, DENIED), (REVOKED, REVOKED)]
            check(first == ("ACCEPT", stage, *expected[stage-1]), f"change at first/{stage}: {first}")
            # A request anchored after rotation sees the new key on both sides.
            new = expected[stage-1] if stage < 4 else (DENIED, DENIED)
            check(latest == ("ACCEPT", stage, *new), f"change at tip/{stage}: {latest}")
        return tape.lines, tape.answers


def retention():
    with bench() as lab:
        tape = Tape(lab)
        first = lab.head
        lab.registry.later_state = "active"
        lab.registry.points = lab.chain.points = [lab.chain.points[0], first]
        for i in range(9):
            lab.tick = i*5*SECOND
            if i:
                point = replace(first, timestamp=first.timestamp+12*i, number=first.number+i,
                                block_hash=h(f"extra header {i}"), state_root=h(f"extra root {i}"))
                lab.chain.el[hx(point.block_hash)] = dict(
                    number=hex(point.number), hash=hx(point.block_hash), stateRoot=hx(point.state_root),
                    timestamp=hex(point.timestamp), parentHash=hx(lab.head.block_hash))
                lab.chain.points.append(point)
                lab.head = point
                lab.chain.head = i+1
            check(tape.publish(force=bool(i))[0] == "ACCEPT", "advancing tip")
            expected = "FINALITY_REQUIRED" if i == 8 else "ACCEPT"
            check(tape.request(first)[0] == expected, "retention boundary")
        check(tape.request(lab.chain.points[2])[0] == "ACCEPT", "second header")
        check(tape.request(replace(lab.head, state_root=h("absent")))[0] == "FINALITY_REQUIRED", "unknown")
        return tape.lines, tape.answers

def raw(line):
    return None if line == "-" else bytes.fromhex(line)


def replay(lines):
    """Read the public tape back through an unmodified PipePort, no publisher key."""
    route = None
    results = []
    with ExitStack() as stack:
        for text in lines:
            kind, *args = text.split(" ")
            if kind in ("S", "T"):
                stack.close()
                key, stamp, *ids = map(bytes.fromhex, args)
                nfts = tuple(int.from_bytes(x, "big") for x in ids[:3])
                selection = Selection(nfts, tuple(ids[3:7]), tuple(ids[7:]))
                route = (1, 3, 2) if kind == "S" else (1, 2, 3)
                # Both archived configurations used the same in-memory deployment.
                binding = LightChain().light
                check(stamp == binding.fingerprint, "unknown test deployment")
                writer, markers = stack.enter_context(publication_fds())
                r, w = os.pipe()
                stack.callback(os.close, r)
                stack.callback(os.close, w)
                os.set_blocking(w, False)
                port = PipePort(r, key, binding, selection, publication=markers[0],
                                monotonic=lambda: tick, wall=lambda: wall)
                continue
            check(route and kind == "R", "missing setup")
            tick_ns, wall_ns, marker, record, cp = args
            tick = int(tick_ns)/SECOND
            # Reconstruct the represented nanosecond, never round into a prior bin.
            if _ns(tick) < int(tick_ns):
                tick = math.nextafter(tick, math.inf)
            wall = int(wall_ns)//SECOND
            check(_ns(tick) == int(tick_ns) and _ns(wall) == int(wall_ns), "outside generated clocks")
            os.ftruncate(writer, 0)
            if marker != "-":
                check(os.pwrite(writer, raw(marker), 0) == 40, "marker")
            if record != "-":
                check(os.write(w, raw(record)) == SIZE, "short record")
            point = None
            if cp != "-":
                data = raw(cp)
                check(len(data) == 80, "bad checkpoint")
                point = Checkpoint(int.from_bytes(data[:8], "big"), data[8:40], data[40:72],
                                   int.from_bytes(data[72:], "big"))
            results.append(query(port, route, wall, point))
    return results


def controls():
    with bench() as lab:
        t = Tape(lab)
        check(t.publish()[0] == "ACCEPT", "control setup")
        lab.tick = 6*SECOND
        check(t.request()[0] == "ACCEPT", "six seconds")
        lab.tick += 1
        check(t.request()[0] == UNAVAILABLE, "six seconds plus one")
        check(t.publish()[0] == "ACCEPT", "renewal after lease")
    yield "lease", t.lines, t.answers
    with bench(age=1795) as lab:
        age = Tape(lab)
        age.publish()
        lab.tick = SECOND
        lab.epoch += 2
        check(age.request()[0] == "ACCEPT", "positive correction")
        lab.epoch -= 2
        lab.tick = 4*SECOND-1
        check(age.request()[0] == "ACCEPT", "before adjusted expiry")
        lab.tick += 1
        check(age.request()[0] == "STATE_STALE", "adjusted expiry")
    yield "clock_peak", age.lines, age.answers

    setup, initial, _, _, renewal = t.lines
    def changed(text, col, value):
        fields = text.split()
        fields[col] = value
        return " ".join(fields)

    key, stamp = setup.split()[1:3]
    fields = initial.split()
    different = h("unrelated public test input").hex()
    check(different != key and different != stamp, "setup")
    signature_change = fields[4][:-2]+f"{int(fields[4][-2:], 16)^1:02x}"
    variants = [
        ("foreign_key", [changed(setup, 1, different), changed(initial, 3, different+fields[3][64:])],
         UNAVAILABLE, 0),
        ("foreign_selection", [changed(setup, 6, different), initial], UNAVAILABLE, 0),
        ("signature", [setup, changed(initial, 4, signature_change)], UNAVAILABLE, 0),
        ("missing", [setup, changed(initial, 4, "-")], UNAVAILABLE, 0),
        ("repeat", [setup, initial, changed(renewal, 4, fields[4])], "STATE_CONFLICT", 1),
        ("clock", [setup, initial, changed(t.lines[2], 2, fields[2])], "TIME_UNTRUSTED", 1),
    ]
    for name, lines, code, seq in variants:
        # Recheck the failure. With a foreign key or selection, even the
        # original record still disagrees with that setup.
        lines = lines+[initial if not seq else renewal]
        answers = replay(lines)
        check(answers[-2:] == [(code, seq, "-", "-")]*2, name)
        yield name, lines, answers


def series():
    yield "windows", *four_windows()
    CumulativeCases.setUpClass()
    for permuted in (False, True):
        yield ("permuted" if permuted else "contracts"), *changes(CumulativeCases.data, permuted)
    yield "retention", *retention()
    yield from controls()


def encode(lines):
    return ("\n".join(lines)+"\n").encode("ascii")


def generate(target):
    target.mkdir(mode=0o700)
    summary = {}
    lines, answers = [], []
    for name, events, expected in series():
        check(replay(events) == expected, "replay mismatch: "+name)
        summary[name] = dict(start=len(answers)+1, rows=len(expected),
                             states=dict(Counter(row[0] for row in expected)))
        if name in ("contracts", "permuted"):
            summary[name]["paths"] = [r[2:] for r in expected if r[0] == "ACCEPT"]
        lines.extend(events)
        answers.extend(expected)
    inputs = encode(lines)
    decisions = encode([" ".join(map(str, row)) for row in answers])
    result = dict(rows=len(answers), series=summary,
                  public_sha256=sha256(inputs).hexdigest(),
                  decisions_sha256=sha256(decisions).hexdigest())
    (target/"input.txt").write_bytes(inputs)
    (target/"expected.txt").write_bytes(decisions)
    (target/"result.json").write_text(json.dumps(result, indent=2, sort_keys=True)+"\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    check(len(sys.argv) == 2, "usage: publication_trial.py NEW_DIRECTORY")
    generate(Path(sys.argv[1]))
