"""Run the ROUTE-009 queue with participant transit routers over local pipes."""
from collections import Counter
from pathlib import Path
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from mixed_peer import read_value, send_value
from node9 import Router, fixture
from profile8 import MODES, OMIT, PEERS, PROFILE, best, canonical, check
from bcp.wire import decode_ethernet, digest
from eight_protocol import verify
import test_seven_nodes as queue
import worker


class Transit:
    """The queue supplies local time and ports. The participant constructs every outgoing frame."""

    def __init__(self, n, ports):
        self.n, self.ports = n, ports
        self.log = {"events": []}

    def boot(self, generation):
        self.log["events"].append([worker.clock(), "boot", generation])
        self.exchange("boot", 0)

    def ready(self):
        return self.complete

    def needs_probe(self, peer):
        return peer in self.probes

    def hello(self, peer):
        self.exchange("hello", peer)

    def rx(self, peer):
        raw, _ = self.ports[peer].recvfrom(1514)
        self.log["events"].append([worker.clock(), "rx", peer, digest(raw).hex()])
        # Omitted frames stay outside the participant, as for Python.
        if self.omit_ingress(worker.clock(), peer, raw):
            self.log["events"].append([worker.clock(), "loss", peer, digest(raw).hex()])
            return
        self.exchange("rx", peer, raw)

    def exchange(self, op, peer, raw=b""):
        at = worker.clock()
        response = self.respond(dict(op=op, node=self.n, peer=peer, us=at, frame=raw.hex()))
        self.complete, self.probes = response["Ready"], response["Probes"]
        disposition = response["Disposition"]
        if disposition:
            check(op == "rx" and disposition in ("prefer", "hold", "reject", "superseded")
                  and not response["Frames"], "invalid disposition")
            event = [at, disposition, peer, digest(raw).hex()]
            if disposition == "reject":
                event.append(response["Code"])
            self.log["events"].append(event)
        for tx in response["Frames"]:
            target, wire = tx["Peer"], bytes.fromhex(tx["Frame"])
            check(14 <= len(wire) <= 1514 and target in self.ports, "invalid participant transmission")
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


def simulate_mixed(mode, public, announce, response, halt):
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
        announce(roster)
        return keys, roster

    sender, _, kind, count = OMIT[mode]

    fault = f"{sender},{kind},{count}"

    ingress = fixture(fault, Router)

    class Participant(Transit, ingress):
        respond = staticmethod(response)

    class Mixed(ingress):
        def __new__(cls, n, keys, ports, config, journal):
            if n in public:
                check(keys is None, "unexpected participant private key")
                return Participant(n, ports)
            return super().__new__(cls)

    with patch.object(queue, "identities", registrations):
        return queue.simulate(mode, router=Mixed, on_halt=halt)


def assess(mode, state, rows, wires, reference=Router):
    sender, _, kind, count = OMIT[mode]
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
    _, baseline, original = queue.simulate(mode, router=fixture(f"{sender},{kind},{count}", reference))
    observed = trace(rows, wires)
    check(canonical(observed) == canonical(trace(baseline, original)), "mixed queue differs from Python reference")
    return dict(done=True, frames=len(wires), events=len(observed[1]),
                trace=digest(canonical(observed)).hex())


def run(mode, *, processes=False):
    public = {int(n): pair for n, pair in read_value(1024).items()}
    third = {3, 7, 8, 13} if processes else {3, 8}
    check(set(public) in (third, {3, 7, 8, 19}, {3, 4, 8, 13}), "unexpected Go placement")

    def halt(n, at):
        if n in public:
            send_value(dict(op="halt", node=n, us=at))
            check(read_value(64) is True, "missing exit confirmation")

    def respond(event):
        send_value(event)
        return read_value(10000)

    trial = simulate_mixed(mode, public, send_value, respond, halt if processes else None)
    send_value(assess(mode, *trial))


if __name__ == "__main__":
    check(len(sys.argv) >= 2 and sys.argv[1] in MODES and sys.argv[2:] in ([], ["processes"]),
          "expected scenario and optional processes flag")
    run(sys.argv[1], processes=len(sys.argv) == 3)
