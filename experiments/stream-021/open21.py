"""Sequential IXO3 opening by two local ROUTE-005 participants."""
from pathlib import Path
import secrets
import sys

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent/name) for name in ("route-005", "stream-006")]
import opening
from profile5 import PROFILE, check, connection, edge, elapsed
from topology import PATHS, path
from bcp import build
from bcp.wire import digest
from select_path import choose


class Opening:
    """Mixin for Speaker. Each endpoint owns its own journal and opening state."""

    def _pinned21(self):
        check(self.source in (1, 2) and self.n in (1, 2) and
              tuple(self.paths) == tuple(path(base, 0, self.source) for base in (3, 23)),
              "unexpected IXO3 paths")
        check(self.point == self.core.state.packet.checkpoint == self.core.state.latest.checkpoint,
              "changed opening checkpoint")

    def _select21(self, lane, kind, size):
        forward = kind == 5
        via = None if forward else self.paths[lane][::-1]
        avoid = self.paths[0] if forward and lane else None
        policy = connection(self.n, 3-self.n), 1
        up = {peer: {sid} for peer, sid in self.sessions.items()}
        at = self.us()
        clock = elapsed(at)
        if lane == 0:
            found = {(self.n,)+f.fields["path"] for f in self.core.routes(**clock)}
            check(found == {p if self.n == 1 else p[::-1] for p in PATHS}, "incomplete discovery")
        self.event(at, "choose", lane, kind)
        selected = choose(self.core, destination=3-self.n, connection=policy, up=up,
                          traffic=kind-5, size=size, via=via, disjoint_from=avoid, **clock)
        check(selected.nodes == (self.paths[lane] if forward else via), "IXO3 path selection")
        self.core.state.authorize_path(selected.nodes, selected.edges, connection=policy,
                                       traffic=kind-5, size=1308 if forward else 60, max_hops=7)
        return selected, clock["now"]

    def _packet21(self, lane, kind, raw, plain, issued=None):
        route, now = self._select21(lane, kind, len(plain)+16)
        target = self.core.state.packet.nodes[3-self.n]
        rule = self.core.state.packet.connections[connection(self.n, 3-self.n)]
        message, request = opening.identity(raw)
        if kind == 5:
            issued = now
            self.core.journal.remember_request(self.n, 3-self.n, message, request, raw)
        # Both packets on a lane use the time of the requester's selection.
        return build.packet(PROFILE, kind, self.point, self.me, target, rule,
                            message, secrets.token_bytes(32), plain, route.nodes, route.edges,
                            route.session, self.next_sequence(route.nodes[1]), 0,
                            self.sign, self.sign, X25519PublicKey.from_public_bytes(target.encryption_key),
                            issued=issued, expires=issued+60, request_hash=request)

    def begin(self):
        self._pinned21()
        check(self.n == self.source and not self.opened and not self.manifests and
              not hasattr(self, "_requests21"), "unexpected opening start")
        stream = secrets.token_bytes(16)
        keys = tuple(secrets.token_bytes(32) for _ in range(4))
        check(len(set(keys)) == 4, "repeated IXO3 keys")
        self._requests21 = tuple(opening.encode(stream, self.total, self.checksum, keys[2*i],
                                                keys[2*i+1], i) for i in (0, 1))
        self._request21(0)

    def _request21(self, lane):
        raw = self._requests21[lane]
        frame = self._packet21(lane, 5, raw, raw)
        self._pending21 = frame.fields["immutable_hash"], frame.fields["issued"]
        self.tx(self.paths[lane][1], frame)

    def deliver(self, result):
        """Only authenticated BCP DELIVER decisions enter the opening state machine."""
        self._pinned21()
        lane = len(self.opened)
        sending = self.n == self.source
        kind = 6 if sending else 5
        check(lane in (0, 1) and set(self.opened) == set(self.manifests) == set(range(lane))
              and result.action == "DELIVER" and result.frame.kind == kind
              and result.disposition == ("RECEIPT" if sending else "NEW"), "IXO3 phase")
        f = result.frame.fields
        nodes = self.paths[lane][::-1] if sending else self.paths[lane]
        policy = connection(3-self.n, self.n), 1
        edges = tuple((edge(a, b), 1) for a, b in zip(nodes, nodes[1:]))
        check(f["path"] == nodes and f["edges"] == edges and f["hop_index"] == 6 and
              f["session"] == self.sessions.get(nodes[-2]) and f["checkpoint"] == self.point and
              (f["source"], f["destination"]) == (3-self.n, self.n) and
              (f["rule"], f["version"]) == policy and f["traffic"] == kind-5 and
              f["expires"] == f["issued"]+60 and f["immutable_hash"] == digest(f["immutable"]),
              "IXO3 packet binding")
        self.core.state.authorize_path(nodes, edges, connection=policy, traffic=kind-5,
                                       size=60 if sending else 1308, max_hops=7)
        if sending:
            check(hasattr(self, "_pending21"), "unsolicited receipt")
            context, issued = self._pending21
            check(f["issued"] == issued, "IXO3 receipt issue time")
            raw = self._requests21[lane]
        else:
            raw, context = result.plaintext, f["immutable_hash"]
        manifest = opening.parse(raw, lane)
        check((manifest.total, manifest.digest) == (self.total, self.checksum) and
              opening.identity(raw) == (f["message"], f["request_hash"]), "IXO3 object binding")
        contexts = tuple(self.opened.values())+(context,)
        expected = opening.receipt(self.source, raw, contexts)
        if sending:
            check(result.plaintext == expected, "IXO3 receipt mismatch")
        if lane == 1:
            opening.validate(self.source, (self._first21, raw), contexts, (self._receipt21, expected))
        else:
            self._first21, self._receipt21 = raw, expected
        if not sending:
            reply = self._packet21(lane, 6, raw, expected, f["issued"])
        self.opened[lane], self.manifests[lane] = context, manifest
        if not sending:
            self.tx(nodes[-2], reply)
        elif lane == 0:
            self._request21(1)
        if lane == 1:
            self.launch()
