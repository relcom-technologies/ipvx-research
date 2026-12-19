"""Deliver two IXO3 requests and their receipts through ROUTE-003 cores."""
from contextlib import ExitStack
from hashlib import sha256
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"stream-002")]
import opening
from control import Control
from mesh import elapsed, occupancy
from topology import NOW, PAIRS, PATHS, check, connection, handshakes, path


class MemoryCircuit:
    """All fixture links are up. The clock and wall readings are synthetic."""

    def begin(self, origin):
        self.wall = []
        self.now = 0
        return NOW*1_000_000

    def up(self, a, b):
        return (a, b) in PAIRS

    def hop(self, a, b, raw):
        check(self.up(a, b) and 14 <= len(raw) <= 1514, "in-memory link")
        self.now += 1
        self.wall.append(self.anchor+self.now)
        return raw


class IXO3Control(Control):
    """Common BCP checks for the in-memory and Ethernet experiments."""

    def wait_round(self):
        raise NotImplementedError

    def transmit(self, a, b, frame, expected):
        decision = super().transmit(a, b, frame, expected)
        check(decision.frame.fields["checkpoint"] == self.snap.checkpoint ==
              self.cores[b].state.latest.checkpoint, "unexpected checkpoint")
        if decision.frame.kind in (5, 6):
            self.packets.append(decision.frame)
        return decision

    def discover(self):
        self.packets = []
        for i, group in enumerate(handshakes()):
            if i:
                # Preserve the core's one-second HELLO spacing between rounds.
                self.wait_round()
            for a, b in group:
                self.establish(a, b)
        check(len(self.frames) == 156 and set(self.session) == set(PAIRS)
              and len(set(self.session.values())) == 52, "neighbor sessions")
        self.propagate(2)
        self.propagate(1)
        check(len(self.frames) == 292, "route advertisements")
        self.report["occupancy"] = occupancy(self.cores)
        for n in (1, 2):
            routes = self.cores[n].routes(**elapsed(self.us()))
            check([(n,)+frame.fields["path"] for frame in routes] ==
                  [p if n == 1 else p[::-1] for p in PATHS], "route discovery")

    def deliver(self, route, kind, message, request, plain):
        """Bind each authenticated ingress to the selected path and original packet."""
        before = len(self.packets)
        got = self._deliver(route, kind, message, request, plain, self.open_issued)
        frames = self.packets[before:]
        nodes = route.nodes
        check(len(frames) == len(nodes)-1 == 7, "opening hop count")
        fields = got.frame.fields
        context = fields["immutable_hash"]
        check(context == sha256(fields["immutable"]).digest(), "immutable packet hash")
        check((fields["message"], fields["request_hash"]) == (message, request)
              and (fields["rule"], fields["version"]) == (connection(nodes[0], nodes[-1]), 1)
              and len(fields["ciphertext"]) == len(plain)+16, "opening identity or policy")
        sessions = []
        for hop, frame in enumerate(frames):
            f = frame.fields
            a, b = nodes[hop:hop+2]
            check(frame.kind == kind and f["path"] == nodes and f["edges"] == route.edges
                  and f["hop_index"] == hop and f["session"] == self.session[a, b]
                  and f["immutable"] == fields["immutable"] and f["immutable_hash"] == context,
                  "opening hop binding")
            sessions.append(f["session"])
        check(sessions[0] == route.session, "selected opening session")
        return got.plaintext, context, tuple(sessions)

    def opening_route(self, lane, picked, size, paths):
        """Retain the fixed selection check for the original fixture."""
        route = self._choose(self.source, picked, 0, size,
                             disjoint_from=paths[0] if lane else None)
        check(route.nodes == path((3, 23)[lane], 0, self.source), "rank or disjointness")
        return route

    def open_pair(self, total, digest, stream, keys):
        """Publish paths only after verifying both receipts for the same object."""
        check(not self.frames and type(keys) is tuple and len(keys) == 4, "fresh opening")
        source = self.source
        requests = tuple(opening.encode(stream, total, digest, keys[2*i], keys[2*i+1], i)
                         for i in range(2))
        opens, contexts, receipts = [], [], []
        paths, entries = [], []
        self.discover()
        for lane, raw in enumerate(requests):
            message, request = opening.identity(raw)
            picked = self.us()
            # As in STREAM-002, bind both directions to the lane selection time.
            self.open_issued = elapsed(picked)["now"]
            route = self.opening_route(lane, picked, len(raw)+16, paths)
            opened, context, sessions = self.deliver(route, 5, message, request, raw)
            manifest = opening.parse(opened, lane)
            if lane == 0:
                staged = manifest
            else:
                # The receiver must agree on one object before issuing phase 2.
                check((staged.stream, staged.total, staged.digest) ==
                      (manifest.stream, manifest.total, manifest.digest), "IXO3 object mismatch")
                check(len({staged.data, staged.ack, manifest.data, manifest.ack}) == 4,
                      "repeated IXO3 content key")
            opens.append(opened)
            contexts.append(context)
            receipt = opening.receipt(source, opened, tuple(contexts))
            returning = self.us()
            reverse = self._choose(3-source, returning, 1, len(receipt)+16, via=route.nodes[::-1])
            check(reverse.nodes == route.nodes[::-1], "receipt route")
            received, _, reverse_sessions = self.deliver(reverse, 6, message, request, receipt)
            check(reverse_sessions == sessions[::-1], "receipt sessions")
            receipts.append(received)
            paths.append(route.nodes)
            entries.append(dict(index=lane, context=context.hex(),
                                picked_us=picked, return_us=returning))
        check(len(self.frames) == 320, "control frame count")
        pair = tuple(opens), tuple(contexts), tuple(receipts)
        accepted = opening.validate(source, *pair)
        self.paths = paths
        self.report["opens"] = entries
        return pair, accepted


class OfflineControl(IXO3Control):
    def us(self):
        return self.circuit.now

    def wait_round(self):
        self.circuit.now += 1_020_000


def exchange(source: int, total: int, digest: bytes, stream: bytes,
             keys: tuple[bytes, bytes, bytes, bytes]):
    """Return authenticated OPENs, contexts, receipts and node paths in lane order."""
    with ExitStack() as stack:
        # Trial gives each core a fresh in-memory Journal owned by this stack.
        control = OfflineControl(source, MemoryCircuit(), stack)
        pair, _ = control.open_pair(total, digest, stream, keys)
        return (*pair, tuple(control.paths))
