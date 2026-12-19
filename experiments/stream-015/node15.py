"""Private pipe participant for a single already opened alternate path."""
from contextlib import ExitStack
from collections import Counter
import json
import os
from pathlib import Path
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from renewal import NEW, OLD, Participant, Pin, START, sites
from mesh import elapsed, fresh_core
from topology import PROFILE, check, mac, sign
from capture_reader import document
from bcp.core import verify
from bcp.wire import decode_ethernet, digest, signing_inputs
from layout import binding
import opening
sys.path.insert(0, str(HERE.parent/"interop-007"))
from binding import Relay


def read(limit=8192):
    line = sys.stdin.buffer.readline(limit+1)
    check(len(line) <= limit and line.endswith(b"\n"), "invalid input")
    return document(line)


def send(**fields):
    print(json.dumps(fields, allow_nan=False, separators=(",", ":")), flush=True)


def check_sent(packet, view, n):
    # sent_* updates the state of a local origin. Recovered records need
    # authentication too, including the immutable part beneath each hop.
    kind, f = packet.kind, packet.fields
    signed = signing_inputs(packet)
    label = ("hello", "challenge", "confirm", "route_link", "hop", "hop")[kind-1]
    verify(view.key(n), f["signature"], signed[label])
    if kind == 4:
        check(f["path"][0] == n, "route origin")
        for node, sig, message in zip(f["path"], f["node_signatures"], signed["route_nodes"], strict=True):
            verify(view.key(node), sig, message)
    if kind >= 5:
        check(digest(f["immutable"]) == f["immutable_hash"]
              and digest(f["ciphertext"]) == f["payload_hash"], "opening record")
        verify(view.key(f["source"]), f["source_signature"], signed["source"])


def restore(config, stack):
    """Replay only events in which this participant was a direct neighbour."""
    source = config["source"]
    n = config["node"]
    nodes = sites.expected(source, "final")[1]
    core = fresh_core(n, stack)
    core.state = view = sites.initial(source, "final")
    point = view.packet.checkpoint
    pin = Pin(nodes, tuple(map(bytes.fromhex, config["sessions"])),
              tuple(map(bytes.fromhex, config["contexts"])), point, view.latest.checkpoint)
    pin.encode()
    check(n in nodes and config["checkpoint"] == point.encode().hex(), "initial binding")
    seq = Counter()
    seen = []
    sent = []
    at = 0
    receipts = []
    opens = tuple(map(bytes.fromhex, config["opens"]))
    check(len(opens) == (2 if n == source else 0), "sender input")
    for t, a, b, raw in config["local"]:
        check(n in (a, b) and type(t) is int and at < t <= START, "adjacent history")
        at = t
        wire = bytes.fromhex(raw)
        dst, src, packet = decode_ethernet(wire, PROFILE)
        kind, f = packet.kind, packet.fields
        check(1 <= kind <= 6, "unexpected setup frame")
        # A synthetic hop takes one microsecond from send to ingress.
        clock = elapsed(at-1 if n == a else at)
        check(src == mac(a) and dst == (b"\xff"*6 if kind == 1 else mac(b))
              and f["checkpoint"] == point, "adjacent binding")
        if kind >= 4:
            seq[a, b] += 1
            check(f["sequence"] == seq[a, b], "setup order")
        if kind in (5, 6):
            check((f["sender"], f["next"]) == (a, b), "opening direction")
            lane = int(23 in f["path"])
            path = sites.expected(source, "final")[lane]
            check(f["path"] == (path if kind == 5 else path[::-1]), "opening path")
            if lane:
                check(f["session"] == pin.session(a, b), "opening session")
            if kind == 5:
                check(f["immutable_hash"] == pin.contexts[lane], "opening context")
                if n == source:
                    message, request = opening.identity(opens[lane])
                    check((message, request) == (f["message"], f["request_hash"]), "manifest")
                    core.journal.remember_request(source, 3-source, message, request, opens[lane])
        if n == a:
            check_sent(packet, view, n)
            if kind in (5, 6):
                sent.append((lane, kind))
            if kind == 1:
                core.sent_hello(packet, clock["monotonic"])
            elif kind == 2:
                core.sent_challenge(packet, clock["monotonic"])
            elif kind == 3:
                core.sent_confirm(packet, **clock)
        else:
            result = core.receive(wire, **clock)
            if kind in (5, 6):
                seen.append((lane, kind))
                if n == source:
                    receipts.append(result.plaintext)
    if n == source:
        opening.validate(source, opens, pin.contexts, tuple(receipts))
    expected = ([(0, 6), (1, 6)] if n == source else
                [(0, 5), (1, 5)] if n < 3 else [(1, 5), (1, 6)])
    outgoing = ([(0, 5), (1, 5)] if n == source else
                [(0, 6), (1, 6)] if n < 3 else [(1, 5), (1, 6)])
    check(seen == expected and sent == outgoing, "incomplete opening")
    pin.authorize(core, 0)
    return core, pin, {b: v for (a, b), v in seq.items() if a == n}


def route_relay(lib, pin, n, stack):
    nodes = pin.nodes
    i = nodes.index(n)
    lanes = (None, dict(nodes=nodes, context=pin.contexts[1], sessions=pin.sessions))
    pairs = ((nodes[i-1], n), (n, nodes[i+1]), (nodes[i+1], n), (n, nodes[i-1]))
    keys = b"".join(binding(lanes, 1, a, b) for a, b in pairs)
    relay = stack.enter_context(Relay(lib, 1, i, sites.TOTAL, nodes, pin.contexts[1], keys))
    relay.grant(0, OLD)
    return relay


def grant_file(writer, reader):
    # The supervisor is idle on the file pipes during this operation.
    # Do not advertise a grant until the local endpoint has committed it.
    raw = b'{"op":"grant","lane":1,"until":6700000}\n'
    check(os.write(writer, raw) == len(raw), "short local grant")
    data = b""
    while len(data) <= 512 and b"\n" not in data:
        part = os.read(reader, 513-len(data))
        check(part, "no local response")
        data += part
    check(len(data) <= 512 and data.endswith(b"\n"), "grant response")
    reply = document(data)
    check(reply == dict(op="granted", at=reply.get("at"), lane=1, until=NEW)
          and type(reply["at"]) is int and type(reply["lane"]) is int
          and type(reply["until"]) is int and NEW-4_500_000 <= reply["at"] < OLD,
          "local worker refused")
    return reply


def run(stack):
    config = read(250_000)
    n = config["node"]
    core, pin, seq = restore(config, stack)
    ports = tuple(map(int, sys.argv[2:]))
    check(len(ports) == (2 if n < 3 else 0), "worker scope")
    relay = None if ports else route_relay(Path(sys.argv[1]), pin, n, stack)
    send(ready=n)
    check(read() == {"start": True}, "start barrier")
    origin = time.monotonic_ns()//1000

    def now():
        return time.monotonic_ns()//1000-origin

    def commit(at):
        nonlocal receipt
        if relay is None:
            receipt = grant_file(*ports)
        else:
            relay.grant(at, NEW)
            check(relay.current(now()), "relay refused")

    agent = Participant(core, sign(n), pin, seq, now, commit)
    send(origin=origin)
    while True:
        task = read()
        if task == {"stop": True}:
            send(stopped=n)
            return
        if task.keys() == {"renew"}:
            receipt = None
            raw = task["renew"]
            out, local, grant = agent.step(None if raw is None else bytes.fromhex(raw))
            send(output=out.hex() if out else None, at=local, grant=grant, receipt=receipt)
        else:
            check(relay is not None and task.keys() == {"direction", "frame"}, "unexpected command")
            raw = bytes.fromhex(task["frame"])
            until = NEW if agent.granted is not None else OLD
            out = relay.frame(task["direction"], agent.check(until), raw)
            check(relay.current(agent.check(until)), "expired before output")
            send(frame=out.hex())


if __name__ == "__main__":
    with ExitStack() as stack:
        run(stack)
