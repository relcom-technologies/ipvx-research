"""Open and renew two bulk paths using the ROUTE-003 BCP control plane."""
from pathlib import Path
import secrets
import sys
import time

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"route-003"))
from mesh import Trial, elapsed, occupancy
from topology import PATHS, PROFILE, check, connection, edge, handshakes, path
from bcp import build
from bcp.wire import digest, uint
from runners.bcp02.routes import advertise
from select_path import choose


class Control(Trial):
    def __init__(self, source, circuit, stack):
        check(type(source) is int and source in (1, 2), "source")
        super().__init__(source, circuit, stack)
        del self.report["packets"], self.report["updates"]
        self.report.update(schema="STREAM-002/control/1", opens=[], renewals=[])
        self.paths = []

    def _choose(self, a, at, traffic, size, *, via=None, disjoint_from=None):
        core = self.cores[a]
        policy = (connection(a, 3-a), 1)
        route = choose(core, destination=3-a, connection=policy, up=self.up(a),
                       traffic=traffic, size=size, via=via, disjoint_from=disjoint_from,
                       **elapsed(at))
        # The BCP MTU applies to the opening packet. Separately authorize the
        # largest encrypted bulk record on this same connection and every edge.
        core.state.authorize_path(route.nodes, route.edges, connection=policy,
                                  traffic=traffic, size=1308 if traffic == 0 else 60, max_hops=7)
        return route

    def _deliver(self, route, kind, message, rh, plain, issued):
        nodes = route.nodes
        a, b = nodes[0], nodes[-1]
        if kind == 5:
            self.cores[a].journal.remember_request(a, b, message, rh, plain)
        frame = build.packet(PROFILE, kind, self.snap.checkpoint, self.snap.nodes[a], self.snap.nodes[b],
                             self.snap.connections[connection(a, b)], message, secrets.token_bytes(32),
                             plain, nodes, route.edges, route.session, self.seq(a, nodes[1]), 0,
                             self.signers[a], self.signers[a],
                             X25519PublicKey.from_public_bytes(self.snap.nodes[b].encryption_key),
                             issued=issued, expires=issued+60, request_hash=rh)
        for i, (src, dst) in enumerate(zip(nodes, nodes[1:])):
            result = self.transmit(src, dst, frame, "DELIVER" if dst == b else "FORWARD")
            if dst != b:
                check(result.plaintext is None, "plaintext at relay")
                peer = nodes[i+2]
                frame = build.rewrap(result.frame, self.session[dst, peer], self.seq(dst, peer),
                                     i+1, self.signers[dst])
        check(result.disposition == ("NEW" if kind == 5 else "RECEIPT") and
              result.plaintext == plain, "opening exchange")
        return result

    def _open(self, index, plain):
        a = self.source
        message = digest(b"IPvX/STREAM-002/open\0"+plain)
        rh = digest(plain)
        primary = self.paths[0] if index else None
        picked = self.us()
        route = self._choose(a, picked, 0, len(plain)+16, disjoint_from=primary)
        check(route.nodes == path((3, 23)[index], 0, a), "rank or disjointness")
        issued = elapsed(picked)["now"]
        got = self._deliver(route, 5, message, rh, plain, issued)
        context = got.frame.fields["immutable_hash"]
        receipt = build.receipt_plaintext(a, message, rh, 1)
        returning = self.us()
        reverse = self._choose(3-a, returning, 1, len(receipt)+16, via=route.nodes[::-1])
        self._deliver(reverse, 6, message, rh, receipt, issued)
        self.paths.append(route.nodes)
        self.report["opens"].append(dict(index=index, context=context.hex(),
                                         picked_us=picked, return_us=returning))
        return dict(nodes=route.nodes, context=context, data=got.plaintext[60:92],
                    ack=got.plaintext[92:124], sessions=[self.session[p] for p in
                                                       zip(route.nodes, route.nodes[1:])])

    def prepare(self, total: int, checksum: bytes) -> list[dict]:
        check(not self.frames and type(total) is int and 1 <= total <= 1_000_000_000 and
              type(checksum) is bytes and len(checksum) == 32, "stream parameters")
        for i, group in enumerate(handshakes()):
            if i:
                time.sleep(1.02)
            for a, b in group:
                self.establish(a, b)
        self.propagate(2)
        self.propagate(1)
        check(len(self.frames) == 292 and len(self.session) == 104, "setup")
        self.report["occupancy"] = occupancy(self.cores)
        for n in (1, 2):
            advertised = self.cores[n].routes(**elapsed(self.us()))
            check([(n,)+f.fields["path"] for f in advertised] ==
                  [p if n == 1 else p[::-1] for p in PATHS], "route discovery")
        stream = secrets.token_bytes(16)
        keys = [secrets.token_bytes(32) for _ in range(4)]
        check(any(stream) and all(map(any, keys)) and len(set(keys)) == 4, "stream keys")
        prefix = b"IXO2"+stream+uint(total, 8)+checksum
        return [self._open(i, prefix+keys[2*i]+keys[2*i+1]) for i in range(2)]

    def _announce(self, nodes):
        nonce = secrets.token_bytes(32)
        issued = elapsed(self.us())["now"]
        suffix = None
        for a, b in zip(nodes, nodes[1:]):
            rule = (edge(a, suffix.fields["path"][0]), 1) if suffix else None
            frame = advertise(PROFILE, self.snap.checkpoint, self.snap.nodes[a], self.signers[a],
                              self.session[a, b], self.seq(a, b), nonce, issued, issued+30,
                              suffix=suffix, edge=rule, view=self.cores[a].state)
            suffix = self.transmit(a, b, frame, "CACHE_ROUTE").frame

    def renew(self, index: int) -> int:
        check(type(index) is int and index in (0, 1) and len(self.paths) == 2, "path index")
        nodes = self.paths[index]
        start = self.us()
        self._announce(nodes[::-1])
        self._announce(nodes)
        self._choose(nodes[0], self.us(), 0, 124+16, via=nodes)
        self._choose(nodes[-1], self.us(), 1, 138+16, via=nodes[::-1])
        self.report["renewals"].append(dict(index=index, start_us=start, end_us=self.us()))
        return start
