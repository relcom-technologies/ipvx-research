"""Run the ROUTE-009 queue with two Go transit routers over local pipes."""
from collections import Counter
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from mixed_peer import read_value, send_value
from node9 import Router, fixture
from profile8 import MODES, OMIT, PEERS, PROFILE, best, canonical, check, initiates
from bcp.wire import decode_ethernet, digest
from eight_protocol import verify
import test_seven_nodes as queue
import worker


class GoTransit:
    """The queue supplies local time and ports. Go constructs every outgoing frame."""

    def __init__(self, n, ports):
        self.n, self.ports, self.connected = n, ports, set()
        self.log = {"events": []}

    def boot(self, generation):
        check(generation == 0, "unexpected transit restart")
        self.log["events"].append([worker.clock(), "boot", generation])

    def ready(self):
        return self.connected == self.ports.keys()

    def needs_probe(self, peer):
        return initiates(self.n, peer) and peer not in self.connected

    def hello(self, peer):
        self.exchange(peer, b"")

    def rx(self, peer):
        raw, _ = self.ports[peer].recvfrom(1514)
        self.log["events"].append([worker.clock(), "rx", peer, digest(raw).hex()])
        self.exchange(peer, raw)

    def exchange(self, peer, raw):
        at = worker.clock()
        send_value(dict(node=self.n, peer=peer, us=at, frame=raw.hex()))
        response = read_value(10000)
        if response["Connected"]:
            self.connected.add(peer)
        for tx in response["Frames"]:
            target, wire = tx["Peer"], bytes.fromhex(tx["Frame"])
            check(14 <= len(wire) <= 1514 and target in self.ports, "invalid Go transmission")
            self.log["events"].append([at, "tx", target, digest(wire).hex()])
            check(self.ports[target].send(wire) == len(wire), "short send")


def trace(rows, wires):
    """Keep local event order and frame relationships across fresh identities."""
    order = {key: i for i, key in enumerate(wires)}
    sessions, frames, events = {}, [], []
    for wire in wires.values():
        dst, src, frame = decode_ethernet(wire, PROFILE)
        fields = frame.fields
        session = fields.get("session")
        ordinal = None if session is None else sessions.setdefault(session, len(sessions))
        frames.append([dst.hex(), src.hex(), len(wire), frame.kind, ordinal,
                       fields.get("sequence"), fields.get("path"), fields.get("hop_index"),
                       fields.get("issued"), fields.get("expires")])
    for n in PEERS:
        for at, op, *args in rows[n]["events"]:
            if op in ("tx", "rx", "loss", "drop", "reject", "prefer", "hold", "superseded"):
                args[1] = order[args[1]]
            events.append([n, at, op, *args])
    return frames, events


def run(mode):
    public = dict(zip((3, 8), read_value(512), strict=True))

    def registrations():
        keys, roster = [], []
        for n in PEERS:
            if n in public:
                keys.append(None)
                roster.append(public[n])
            else:
                pair = worker.Ed25519PrivateKey.generate(), worker.X25519PrivateKey.generate()
                keys.append(pair)
                roster.append(worker.public_keys(*pair))
        send_value(roster)
        return keys, roster

    sender, _, kind, count = OMIT[mode]

    fault = f"{sender},{kind},{count}"

    class Mixed(fixture(fault, Router)):
        def __new__(cls, n, keys, ports, config, journal):
            if n in public:
                check(keys is None and not config["restart"], "Go identity or lifetime")
                return GoTransit(n, ports)
            return super().__new__(cls)

    with patch.object(queue, "identities", registrations):
        state, rows, wires = queue.simulate(mode, router=Mixed)
    check(verify(state, rows, wires) == (6 if mode == "cross" else 4), "incomplete replay")
    events = [e for row in rows.values() for e in row["events"]]
    check(sum(e[1] == "loss" for e in events) == count, "scheduled loss count")
    for n in (1, 2):
        local = rows[n]["events"]
        for k, first in ((5, 0), (6, 1)):
            choices = [tuple(e[4:]) for e in local if e[1] == "choose" and e[3] == k]
            check(choices == [best(mode, n, j) for j in range(first, 4)], "wrong route choice")
            received = Counter(e[2] for e in local if e[1] == "deliver" and e[3] == k)
            check(received == Counter([1, 2, 3]), "missing delivery or receipt")
    # Recreate the ingress fixture because it counts down omitted frames.
    _, baseline, original = queue.simulate(mode, router=fixture(fault, Router))
    observed = trace(rows, wires)
    check(observed == trace(baseline, original), "mixed queue differs from Python reference")
    send_value(dict(done=True, frames=len(wires), events=len(observed[1]),
                    trace=digest(canonical(observed)).hex()))


if __name__ == "__main__":
    check(len(sys.argv) == 2 and sys.argv[1] in MODES, "expected scenario")
    run(sys.argv[1])
