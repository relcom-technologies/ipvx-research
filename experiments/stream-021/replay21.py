"""Replay distributed STREAM-021 startup with the public ROUTE-003 fixture.

The caller supplies the tap index and the startup prefix of each local log.
Keep each participant's event order, even when timestamps tie. Only the two
endpoints decrypt the IXO3 messages. The caller owns the journals' lifetime.
"""
from collections import Counter, deque
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent/name) for name in ("route-003", "stream-006")]
import opening
from capture_reader import advertisement, exports
from mesh import elapsed, fresh_core
from topology import (NOW, PAIRS, PATHS, PEERS, PEER_LINKS, PROFILE, check,
                      connection, handshakes, mac, path, state)
from bcp.wire import decode_ethernet, digest
from select_path import choose


WAVE = 4_000_000
OPEN_AT = 5_100_000
RENEW_AT = 6_400_000
HELLO = {pair: 100_000 + i*1_400_000
         for i, group in enumerate(handshakes()) for pair in group}


def _index(events, raw):
    check(type(events) is dict and events.keys() == set(PEERS) and
          all(type(n) is int and type(rows) is list for n, rows in events.items())
          and sum(map(len, events.values())) == 644, "startup events")
    tx, rx, frames = {}, {}, {}
    for n, rows in events.items():
        last = 0
        for row in rows:
            check(type(row) is list and len(row) == 4, "startup event fields")
            at, op, peer, key = row
            check(type(at) is int and last <= at < RENEW_AT and type(peer) is int, "worker order")
            last = at
            if op == "choose":
                check(at >= OPEN_AT and peer in (0, 1) and type(key) is int and key in (5, 6),
                      "opening choice fields")
                continue
            check(op in ("tx", "rx") and (n, peer) in PAIRS and type(key) is str and
                  key in raw, "startup link")
            a, b, ledger = (n, peer, tx) if op == "tx" else (peer, n, rx)
            check(key not in ledger, "repeated startup frame")
            ledger[key] = a, b, at
            if key not in frames:
                wire = raw[key]
                check(type(wire) is bytes and 14 <= len(wire) <= 1514 and
                      digest(wire).hex() == key, "startup frame digest")
                dst, src, frame = decode_ethernet(wire, PROFILE)
                check(src == mac(a) and dst == (b"\xff"*6 if frame.kind == 1 else mac(b))
                      and frame.fields["checkpoint"] == state().packet.checkpoint, "startup binding")
                frames[key] = frame
    check(len(tx) == 320 and tx.keys() == rx.keys() and
          all(tx[k][:2] == rx[k][:2] and tx[k][2] <= rx[k][2] for k in tx), "startup pairing")
    return frames


class _Replay:
    def __init__(self, events, raw, stack):
        self.frames = _index(events, raw)
        self.raw = raw
        self.queues = {n: deque(events[n]) for n in PEERS}
        self.cores = {n: fresh_core(n, stack) for n in PEERS}
        self.sessions, self.sequences, self.seen = {}, Counter(), set()

    def fresh(self, value):
        check(any(value) and value not in self.seen, "empty or reused startup identifier")
        self.seen.add(value)

    def setup(self, n):
        core, queue = self.cores[n], self.queues[n]
        progress, response = Counter(), None
        while queue and queue[0][0] < WAVE:
            at, op, peer, key = queue.popleft()
            frame = self.frames[key]
            k, f = frame.kind, frame.fields
            sending = op == "tx"
            a, b = (n, peer) if sending != (k == 2) else (peer, n)
            check(1 <= k <= 3 and k == progress[peer]+1 and (a, b) in HELLO,
                  "handshake direction or order")
            if response is not None:
                check(sending and response == (peer, k), "missing handshake response")
                response = None
            progress[peer] = k
            clock = elapsed(at)
            if k == 1:
                check(f["node"] == a and (not sending or HELLO[a, b] <= at <= HELLO[a, b]+250_000),
                      "HELLO identity or timer")
            else:
                check((f["initiator"], f["responder"]) == (a, b) and
                      f["expires"] == NOW+200, "session binding")
            if sending:
                if k == 1:
                    self.fresh(f["nonce"])
                    core.sent_hello(frame, clock["monotonic"])
                elif k == 2:
                    self.fresh(f["responder_nonce"])
                    core.sent_challenge(frame, clock["monotonic"])
                else:
                    self.fresh(f["session"])
                    core.sent_confirm(frame, **clock)
            else:
                result = core.receive(self.raw[key], **clock)
                check(result.action == ("PENDING_CHALLENGE", "CONFIRM_SESSION", "ADMIT_SESSION")[k-1],
                      "handshake admission")
                if k < 3:
                    response = (peer, k+1)
            if k == 3:
                self.sessions[n, peer] = f["session"]
        check(progress == {peer: 3 for peer in PEER_LINKS[n]}, "incomplete local sessions")

    def sequence(self, a, b, f):
        self.sequences[a, b] += 1
        check(f["sequence"] == self.sequences[a, b] and
              f["session"] == self.sessions[a, b], "startup sequence or session")

    def discovery(self):
        for n in PEERS:
            self.setup(n)
        check(len(set(self.sessions.values())) == 52 and
              all(self.sessions[a, b] == self.sessions[b, a] for a, b in PAIRS), "session pairs")
        pending = exports(PATHS) | exports(p[::-1] for p in PATHS)
        for n, queue in self.queues.items():
            # Only a preceding, admitted local receive can supply a suffix.
            # All advertisements are younger than the five-second cache limit.
            accepted = {}
            while queue and queue[0][0] < OPEN_AT:
                at, op, peer, key = queue.popleft()
                frame = self.frames[key]
                f = frame.fields
                check(frame.kind == 4 and f["expires"] == f["issued"]+30, "startup advertisement")
                if op == "tx":
                    self.sequence(n, peer, f)
                    if len(f["path"]) == 1:
                        self.fresh(f["nonce"])
                        check(NOW+4 <= f["issued"] <= elapsed(at)["now"], "origin time")
                    advertisement(frame, n, peer, pending, accepted)
                else:
                    result = self.cores[n].receive(self.raw[key], **elapsed(at))
                    check(result.action == "CACHE_ROUTE", "route admission")
                    accepted[(n,)+f["path"]] = f
        check(not pending, "missing startup exports")

    def select(self, n, lane, kind):
        queue, core = self.queues[n], self.cores[n]
        check(queue and queue[0][1:] == ["choose", lane, kind], "opening choice order")
        clock = elapsed(queue.popleft()[0])
        paths = [p if n == 1 else p[::-1] for p in PATHS]
        check([(n,)+f.fields["path"] for f in core.routes(**clock)] == paths,
              "incomplete discovery")
        nodes = path((3, 23)[lane], 0, n)
        up = {p: {self.sessions[n, p]} for p in PEER_LINKS[n]}
        policy = connection(n, 3-n), 1
        size = 144 if kind == 5 else (154, 186)[lane]
        route = choose(core, destination=3-n, connection=policy, up=up,
                       traffic=kind-5, size=size, via=nodes if kind == 6 else None,
                       disjoint_from=paths[0] if kind == 5 and lane else None, **clock)
        check(route.nodes == nodes, "opening route rank")
        core.state.authorize_path(nodes, route.edges, connection=policy, traffic=kind-5,
                                  size=1308 if kind == 5 else 60, max_hops=7)
        return route, size, clock["now"]

    def deliver(self, n, lane, kind, issued=None):
        route, size, now = self.select(n, lane, kind)
        if kind == 5:
            issued = now
        sessions = []
        for hop, (a, b) in enumerate(zip(route.nodes, route.nodes[1:])):
            tx, rx = self.queues[a], self.queues[b]
            check(tx and tx[0][1:3] == ["tx", b], "opening send order")
            key = tx.popleft()[3]
            check(rx and rx[0][1:] == ["rx", a, key], "opening receive order")
            at = rx.popleft()[0]
            frame = self.frames[key]
            f = frame.fields
            check(frame.kind == kind and f["hop_index"] == hop and
                  (f["sender"], f["next"]) == (a, b) and f["path"] == route.nodes and
                  f["edges"] == route.edges and (f["rule"], f["version"]) == (connection(n, 3-n), 1)
                  and f["issued"] == issued and f["expires"] == issued+60 and
                  len(f["ciphertext"]) == size and f["max_hops"] == 7, "opening binding")
            self.sequence(a, b, f)
            if hop == 0:
                check(route.session == f["session"], "opening first hop")
                self.fresh(f["packet"])
                self.fresh(f["enc"])
                immutable = f["immutable"]
            check(immutable == f["immutable"], "changed opening packet")
            sessions.append(f["session"])
            result = self.cores[b].receive(self.raw[key], **elapsed(at))
            if hop < 6:
                check(result.action == "FORWARD" and result.plaintext is None, "opening relay")
        check(result.action == "DELIVER" and result.disposition == ("NEW" if kind == 5 else "RECEIPT"),
              "opening delivery")
        return result.plaintext, f, sessions


def replay(events, raw, source, total, checksum, stack):
    """Return verified cores, IXO3 lane inputs and last per-link BCP sequences."""
    check(type(source) is int and source in (1, 2) and type(total) is int and
          1 <= total <= 10**9 and type(checksum) is bytes and len(checksum) == 32, "object metadata")
    audit = _Replay(events, raw, stack)
    audit.discovery()
    opens, receipts, lanes = [], [], []
    sender = audit.cores[source].journal
    for lane in (0, 1):
        plain, f, sessions = audit.deliver(source, lane, 5)
        manifest = opening.parse(plain, lane)
        check((manifest.total, manifest.digest) == (total, checksum) and
              opening.identity(plain) == (f["message"], f["request_hash"]), "IXO3 object")
        if lane == 0:
            audit.fresh(manifest.stream)
        audit.fresh(manifest.data)
        audit.fresh(manifest.ack)
        # The authenticated request is recoverable only after endpoint decryption.
        # Reconstruct the sender's pending entry before accepting the response.
        sender.remember_request(source, 3-source, f["message"], f["request_hash"], plain)
        reply, _, reverse = audit.deliver(3-source, lane, 6, f["issued"])
        check(reverse == sessions[::-1], "receipt link sessions")
        opens.append(plain)
        receipts.append(reply)
        lanes.append(dict(nodes=f["path"], context=f["immutable_hash"],
                          data=manifest.data, ack=manifest.ack, sessions=sessions))
    opening.validate(source, tuple(opens), tuple(row["context"] for row in lanes), tuple(receipts))
    check(not any(audit.queues.values()) and sum(audit.sequences.values()) == 164 and
          sender.db.execute("SELECT phase FROM receipts ORDER BY phase").fetchall() == [(1,), (2,)]
          and audit.cores[3-source].journal.db.execute("SELECT COUNT(*) FROM deliveries").fetchone()
          == (2,), "startup completion")
    return audit.cores, lanes, audit.sequences
