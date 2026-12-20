"""Public lab policy, signed discovery and an in-memory site boundary."""
from contextlib import ExitStack
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
import secrets
from struct import pack
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"stream-013")]
from fixture13 import LocalOpening
from choice import choose_pair, offers
from mesh import elapsed
from topology import LINKS, PAIRS, PROFILE, check, connection, edge, path, state, state_root
from bcp.wire import Reject
from capture_reader import HEADER
from check_control import read_control, replay
from layout import binding
import opening


C = frozenset(range(3, 23))
TOTAL = 43_520
INDEX = {"prefix7": 1, "final": 2}
SCHEMA = "STREAM-014/control/1"


def initial(source, fault):
    """Only policy changes. All twelve routes still carry advertisements."""
    check(type(source) is int and source in (1, 2) and fault in INDEX, "deployment")
    view = state()
    edges = dict(view.packet.edges)
    for j in range(INDEX[fault]):
        for branch, a, limit in ((3, source, 1307), (23, 3-source, 185)):
            rule = edge(*path(branch, j, a)[3:5])
            edges[rule] = replace(edges[rule], max_ciphertext=limit)
    snap = view.packet
    root = state_root(snap.nodes, edges, snap.connections)
    point = replace(snap.checkpoint, state_root=root, block_hash=sha256(PROFILE+root).digest())
    packet = replace(snap, checkpoint=point, edges=edges)
    return replace(view, packet=packet, latest=packet)


def surviving(a, b):
    return (a, b) in PAIRS and a not in C and b not in C


def expected(source, fault):
    return tuple(path(base, INDEX[fault], source) for base in (3, 23))


def refuse(operation, *args):
    try:
        operation(*args)
    except Reject as err:
        check(err.code == "NO_AUTHORIZED_ROUTE", "wrong refusal")
        return
    raise ValueError("unexpected route")


def check_cut(options, backup):
    check(len([e for e in LINKS if surviving(*e)]) == 26 and
          len({route.nodes for _, route in options}) == 6 and
          all(C.isdisjoint(route.nodes) for _, route in options) and
          (3, backup) in options, "remaining routes")
    refuse(choose_pair, options)


def material(lanes):
    """The public lab link derivation is for reproducible captures only."""
    paths, ends = [], []
    for i, lane in enumerate(lanes):
        nodes = lane["nodes"]
        links = tuple(zip(nodes, nodes[1:]))
        paths.append(dict(nodes=list(nodes), context=lane["context"], until=4_000_000,
                          forward=[binding(lanes, i, a, b) for a, b in links],
                          reverse=[binding(lanes, i, b, a) for a, b in links]))
        ends.append(dict(data=lane["data"], ack=lane["ack"]))
    return paths, ends


class Sites(LocalOpening):
    def __init__(self, source, fault, stack):
        super().__init__(source, stack)
        self.view = initial(source, fault)
        self.snap = self.view.packet
        for core in self.cores.values():
            core.state = self.view
        self.report.update(schema=SCHEMA, checkpoint=self.snap.checkpoint.encode().hex())
        self.fault = fault
        self.capture = bytearray(HEADER)
        self.offline = False
        self.elapsed = None
        self.circuit.up = self.up_link
        self.circuit.hop = self.capture_control

    def up_link(self, a, b):
        return surviving(a, b) if self.offline else (a, b) in PAIRS

    def us(self):
        # The BCP clock starts with synthetic HELLO spacing. During
        # forwarding it advances even in the absence of BCP messages.
        return self.circuit.now if self.elapsed is None else self.circuit.now+self.elapsed()

    def capture_control(self, a, b, raw):
        check(self.up_link(a, b) and 14 <= len(raw) <= 1514, "control link")
        if self.elapsed is None:
            self.circuit.now += 1
        stamp = self.circuit.anchor+self.us()
        self.circuit.wall.append(stamp)
        self.capture.extend(pack("<IIII", *divmod(stamp, 1_000_000), len(raw), len(raw)))
        self.capture.extend(raw)
        return raw

    def admit(self, payload):
        check(len(payload) == TOTAL, "input size")
        keys = tuple(secrets.token_bytes(32) for _ in range(4))
        (_, contexts, _), accepted = self.open_pair(
            len(payload), sha256(payload).digest(), secrets.token_bytes(16), keys)
        check(tuple(self.paths) == expected(self.source, self.fault), "unexpected choice")
        lanes = []
        for nodes, context, manifest in zip(self.paths, contexts, accepted, strict=True):
            check(manifest.total == len(payload) and manifest.digest == sha256(payload).digest(),
                  "wrong file")
            lanes.append(dict(nodes=nodes, context=context, data=manifest.data, ack=manifest.ack,
                              sessions=[self.session[p] for p in zip(nodes, nodes[1:])]))
        return material(lanes)

    def start_clock(self, clock):
        check(self.elapsed is None and not self.offline, "already started")
        self.elapsed = clock
        self._confirm(self.us(), (0, 1))
        for i in (0, 1):
            self._confirm_return(i)

    def cut(self):
        check(not self.offline and self.elapsed is not None, "repeated cut")
        self.offline = True
        refuse(self.renew, 0)
        check_cut(self.options(self.us()), self.selected[1])

    def extend(self):
        """Only issue a worker extension after the same admitted paths refresh."""
        check(self.elapsed is not None and self.offline and self.fault == "final"
              and not self.report["renewals"], "unexpected refresh")
        begin = self.elapsed()
        check(2_500_000 <= begin <= 2_650_000, "refresh schedule")
        self.renew(1)
        end = self.elapsed()
        check(end < min(begin+500_000, 4_000_000) and len(self.frames) == 334 and
              all(core.state == self.view for core in self.cores.values()), "stale or changed grant")
        return 6_700_000


class Replay:
    """Derive the two choices before examining the corresponding request."""
    def __init__(self, source, fault):
        self.source = source
        self.view = initial(source, fault)
        self.target = expected(source, fault)
        self.reverse = []

    def options(self, cores, up, at, cut=False):
        a, b = self.source, 3-self.source
        allowed = {p: v for p, v in up(a, False).items() if not cut or surviving(a, p)}
        return offers(cores[a], destination=b, forward=(connection(a, b), 1),
                      reverse=(connection(b, a), 1), up=allowed, **elapsed(at))

    def opening(self, cores, up, index, at):
        current = choose_pair(self.options(cores, up, at))
        check(tuple(x.nodes for x in current) == self.target, "wrong local rank")
        if index == 0:
            self.routes = current
        check(current == self.routes, "changed choice")
        return current[index]

    def remember(self, index, reverse):
        check(index == len(self.reverse), "reply order")
        self.reverse.append(reverse)

    def after_loss(self, cores, up, at):
        check_cut(self.options(cores, up, at, True), self.routes[1])

    def refresh(self, index, forward, reverse):
        check(index == 1 and forward == self.routes[1] and reverse == self.reverse[1],
              "refresh changed binding")


def recover(directory, source, fault, payload):
    policy = Replay(source, fault)
    d, wires, taps = read_control(directory, source, schema=SCHEMA, view=policy.view)
    check(len(d["renewals"]) == int(fault == "final") and len(payload) == TOTAL,
          "refresh count or file length")
    check(d["anchor_us"] == 2_000_000_000_000_000 and
          d["wall_us"] == [d["anchor_us"]+t for t in taps], "observer clock")
    check(taps[:320] == d["observed_us"][:320], "setup clock")
    with ExitStack() as stack:
        lanes = replay(d, wires, taps, TOTAL, sha256(payload).digest(), stack,
                       ixo3=opening, pairing=policy)
    return d, material(lanes)
