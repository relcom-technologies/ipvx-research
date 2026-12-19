"""ROUTE-009 router port v1. The controller reads data and never starts a participant."""
from collections import Counter
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from mixed_mesh import Router, assess, send_value, simulate_mixed
from profile8 import FAIL, MODES, PEERS, PEER_LINKS, PROFILE, canonical, check, view
from bcp.wire import digest
from capture_reader import bounded, document


SCHEMA = "IPvX/ROUTE-009/port/1"
LAYOUTS = {"node7": [7], "node13": [13], "pair": [7, 13]}
LIMIT = 4 << 20


def line(limit):
    raw = sys.stdin.buffer.readline(limit + 1)
    check(0 < len(raw) <= limit and raw.isascii() and raw.endswith(b"\n"), "port line")
    return raw


def wire(value):
    check(type(value) is str and 28 <= len(value) <= 3028, "frame length")
    raw = bytes.fromhex(value)
    check(raw.hex() == value, "noncanonical frame")
    return raw


def validate(event, reply):
    peers = PEER_LINKS[event["node"]]
    check(set(reply) == {"Ready", "Probes", "Disposition", "Code", "Frames"}, "reply fields")
    ready, probes, frames = reply["Ready"], reply["Probes"], reply["Frames"]
    check(type(ready) is bool and type(probes) is list and len(probes) <= len(peers)
          and all(type(p) is int and p in peers for p in probes)
          and len(set(probes)) == len(probes), "readiness")
    check(type(frames) is list and len(frames) <= 1, "output count")
    op = reply["Disposition"]
    check(op in ("", "prefer", "hold", "reject", "superseded")
          and (not op or (event["op"] == "rx" and not frames)), "disposition")
    check(reply["Code"] in (("POLICY_DENIED", "AUTH_FAILED") if op == "reject" else ("",)),
          "reason")
    for tx in frames:
        check(type(tx) is dict and set(tx) == {"Peer", "Frame"}
              and type(tx["Peer"]) is int and tx["Peer"] in peers, "egress port")
        wire(tx["Frame"])
    return [event["node"], event["us"], event["op"], event["peer"], ready, sorted(probes)]


def observed(nodes, records):
    """Sample the Python control at the same event boundaries as the participant."""
    class Reference(Router):
        def sample(self, op, peer):
            if self.n in nodes:
                probes = sorted(p for p in self.ports if self.needs_probe(p))
                records.append([self.n, self.us(), op, peer, self.ready(), probes])

        def boot(self, generation):
            super().boot(generation)
            self.sample("boot", 0)

        def hello(self, peer):
            super().hello(peer)
            self.sample("hello", peer)

        def rx(self, peer):
            super().rx(peer)
            if self.log["events"][-1][1] != "loss":
                self.sample("rx", peer)

    return Reference


def record(mode, layout):
    nodes = LAYOUTS[layout]
    send_value(dict(schema=SCHEMA, nodes=nodes, profile=PROFILE.hex()))
    registrations = document(line(1024))
    check(set(registrations) == {str(n) for n in nodes}, "participant registration")
    public = {n: registrations[str(n)] for n in nodes}
    roster, controls = [], []

    def announce(keys):
        view(keys)  # Reject a malformed registration before releasing the roster.
        roster.extend(keys)
        send_value(keys)

    def respond(event):
        send_value(event)
        reply = document(line(4096))
        controls.append(validate(event, reply))
        return reply

    def halt(n, at):
        if n in nodes:
            send_value(dict(op="halt", node=n, us=at))
            check(line(64) == b"true\n", "missing halt acknowledgement")

    _, rows, wires = simulate_mixed(mode, public, announce, respond, halt)
    return dict(schema=SCHEMA, mode=mode, nodes=nodes, roster=roster, controls=controls,
                frames=[raw.hex() for raw in wires.values()],
                events=[rows[n]["events"] for n in PEERS])


def review(mode, layout, data):
    nodes = LAYOUTS[layout]
    check(set(data) == {"schema", "mode", "nodes", "roster", "controls", "frames", "events"}
          and data["schema"] == SCHEMA and data["mode"] == mode
          and canonical(data["nodes"]) == canonical(nodes), "wrong trial")
    expected = document((HERE / "mixed-results.json").read_bytes())[mode]
    check(type(data["frames"]) is list and len(data["frames"]) == expected["frames"]
          and type(data["events"]) is list and len(data["events"]) == len(PEERS)
          and all(type(row) is list and len(row) <= 1024 for row in data["events"])
          and sum(map(len, data["events"])) == expected["events"], "trial size")
    state = view(data["roster"])
    wires = {}
    for value in data["frames"]:
        raw = wire(value)
        key = digest(raw).hex()
        check(key not in wires, "repeated frame")
        wires[key] = raw
    rows = {n: dict(events=events, restart=n in FAIL[mode])
            for n, events in zip(PEERS, data["events"], strict=True)}
    control = []
    summary = assess(mode, state, rows, wires, observed(nodes, control))
    check(summary["trace"] == expected["trace"], "changed normalized history")
    check(canonical(control) == canonical(data["controls"]), "different readiness or probes")
    restored = sorted(set(nodes).intersection(FAIL[mode]))
    for n in restored:
        events = rows[n]["events"]
        boot, = [i for i, e in enumerate(events) if e[1:] == ["boot", 1]]
        counts = Counter(wires[e[3]][20] for e in events[boot+1:] if e[1] == "tx")
        check(counts[5] == counts[6] == 2, "missing post-restart traffic")
    result = dict(samples=len(control), readiness=digest(canonical(control)).hex(),
                  frames=summary["frames"], events=summary["events"], restored=restored)
    expected_port = document((HERE / "port-results.json").read_bytes())[layout+"/"+mode]
    check(result == expected_port, "changed router observations")
    return dict(summary, nodes=nodes, mode=mode, **result)


def trial(action, mode, layout, path, *, seen=None):
    check(action in ("run", "review") and mode in MODES and layout in LAYOUTS, "arguments")
    if action == "run":
        check(not path.exists() and not path.is_symlink(), "new output required")
        data = record(mode, layout)
        raw = canonical(data)+b"\n"
        check(len(raw) <= LIMIT, "record too large")
    else:
        raw = bounded(path, LIMIT)
        data = document(raw)
        check(raw == canonical(data)+b"\n", "noncanonical record")
    result = review(mode, layout, data)
    if action == "run":
        with path.open("xb") as out:
            out.write(raw)
    if seen is not None:
        register_once(seen, data["roster"])
    return dict(result, evidence=digest(raw).hex())


def register_once(seen, roster):
    keys = {key for pair in roster for key in pair}
    check(len(keys) == 84 and seen.isdisjoint(keys), "repeated public key in series")
    seen.update(keys)


def series(folder):
    expected = {f"{layout}-{mode}.json": (layout, mode)
                for layout in LAYOUTS for mode in MODES}
    check(folder.is_dir() and not folder.is_symlink(), "expected series directory")
    for path in folder.iterdir():
        check(path.name in expected, "unexpected file in series")
    check(all((folder/name).is_file() and not (folder/name).is_symlink()
              for name in expected), "missing trial")
    seen, results = set(), {}
    for name, (layout, mode) in expected.items():
        results[layout+"/"+mode] = trial("review", mode, layout, folder/name, seen=seen)
    return dict(trials=results, keys=len(seen))


if __name__ == "__main__":
    try:
        if len(sys.argv) == 3 and sys.argv[1] == "series":
            send_value(series(Path(sys.argv[2])))
        else:
            check(len(sys.argv) == 5, "usage")
            send_value(trial(*sys.argv[1:4], Path(sys.argv[4])))
    except Exception as error:
        # Never echo third-party fields, local paths or captured frames.
        print("ROUTE-009 port refused input", type(error).__name__, file=sys.stderr)
        sys.exit(1)
