"""Replay a synthetic transit recording from public keys and Ethernet bytes.

The endpoint harness separately checks decrypted content. Here we can
verify the signed request hash, encrypted length and exact bytes forwarded.
"""
from collections import Counter, namedtuple
from contextlib import ExitStack, closing
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"route-008"))
from profile8 import (NOW, PROFILE, canonical, check, connection, edge, elapsed,
                      mac, message, path, payload, view)
from protocol import PublicCore, fresh
from capture_reader import bounded, document
from bcp import build
from bcp.journal import Journal
from bcp.core import verify
from bcp.wire import decode_ethernet, digest, signing_inputs


_INITIAL = ((3, 1), (3, 4), (4, 7), (7, 13), (22, 19), (22, 2), (19, 13))
_RENEW = ((4, 7), (19, 13))
_Flight = namedtuple("_Flight", "sent received src dst raw frame")


def _edges(nodes):
    return tuple((edge(a, b), 1) for a, b in zip(nodes, nodes[1:]))


class _Replay:
    def __init__(self, state, rows, stack, *, nodes=None):
        self.cores = {n: PublicCore(PROFILE, n, mac(n), state, stack.enter_context(closing(Journal())))
                      for n in (path(3, 0) if nodes is None else nodes)}
        self.rows = rows
        self.trace = []
        self.seen = set()
        self.sessions = {}
        self.sequences = Counter()
        self.waiting = {}
        self.changed = Counter()
        self.queued = self.exchanges = self.received = 0

    def receive(self, flight):
        self.cores[flight.dst].accept(flight.raw, flight.frame, elapsed(flight.received))
        self.received += 1

    def send(self, us, a, b, kind, arrival=None, *, lost=False):
        check(not lost or (kind in (5, 6) and arrival is None), "invalid omitted delivery")
        when = -1 if lost else (us if arrival is None else arrival)
        index = len(self.trace)
        row = self.rows[index]
        check(type(row) is list and len(row) == 5 and all(type(x) is int for x in row[:4])
              and row[:4] == [us, when, a, b], f"send order or timing at frame {index}")
        check(type(row[4]) is str and 28 <= len(row[4]) <= 3028, "frame length")
        raw = bytes.fromhex(row[4])
        check(raw.hex() == row[4], "noncanonical frame")
        dst, src, frame = decode_ethernet(raw, PROFILE)
        check(frame.kind == kind and src == mac(a) and dst == (b"\xff"*6 if kind == 1 else mac(b)),
              f"Ethernet binding at frame {index}")
        f, core, clock = frame.fields, self.cores[a], elapsed(us)
        # Normalize random identifiers by the order of the signed exchanges.
        record = [us, when, a, b, kind, len(raw)]
        if kind == 1:
            fresh(self.seen, f["nonce"])
            core.sent_hello(frame, clock["monotonic"])
        elif kind in (2, 3):
            check((f["initiator"], f["responder"]) == ((b, a) if kind == 2 else (a, b))
                  and f["expires"] == NOW + 200, "handshake identity or expiry")
            if kind == 2:
                fresh(self.seen, f["responder_nonce"])
                fresh(self.seen, f["session"])
                self.sessions[f["session"]] = len(self.sessions) + 1
                core.sent_challenge(frame, clock["monotonic"])
            else:
                core.sent_confirm(frame, **clock)
            record.extend([self.sessions[f["session"]], f["expires"]])
        else:
            sid = f["session"]
            session = core._sessions.get(sid)
            self.sequences[sid, a] += 1
            check(session is not None and {session.initiator, session.responder} == {a, b}
                  and clock["now"] <= session.expires and clock["monotonic"] <= session.monotonic_deadline
                  and f["sequence"] == self.sequences[sid, a], "transmit session or sequence")
            record.extend([self.sessions[sid], f["sequence"], f["issued"], f["expires"], f["path"]])
            if kind >= 5:
                record.extend([f["hop_index"], f["message"].hex(), f["request_hash"].hex()])
                if lost:
                    # No receive call can authenticate the last send before a stop.
                    # Check its hop here. The first hop already checked the source.
                    verify(core.state.key(a), f["signature"], signing_inputs(frame)["hop"])
                    check(f["immutable_hash"] == digest(f["immutable"]), "lost hop binding")
                else:
                    self.queued += int(us != when)
        self.trace.append(record)
        flight = _Flight(us, when, a, b, raw, frame)
        if us == when:
            self.receive(flight)
        return flight

    def begin(self, us, a, b, arrival=None):
        hello = self.send(us, a, b, 1)
        reply = self.send(us, b, a, 2, arrival)
        check(reply.frame.fields["initiator_nonce"] == hello.frame.fields["nonce"], "HELLO binding")
        return reply

    def finish(self, reply):
        us, a, b = reply.received, reply.dst, reply.src
        if us != reply.sent:
            self.receive(reply)
        confirm = self.send(us, a, b, 3)
        sid = confirm.frame.fields["session"]
        check(confirm.frame.body[:280] == reply.frame.body[:280], "CONFIRM binding")
        for n, peer in ((a, b), (b, a)):
            core = self.cores[n]
            check([s for s, link in core._sessions.items() if peer in (link.initiator, link.responder)]
                  == [sid] and all(s in core._sessions for s, _ in core._floors), "session replacement")
        if us != reply.sent:
            self.route(us, (b, a), direct=True)

    def route(self, us, nodes, direct=False):
        issued = elapsed(us)["now"]
        previous = None
        for hop, (a, b) in enumerate(zip(nodes, nodes[1:])):
            f = self.send(us, a, b, 4).frame.fields
            suffix = nodes[:hop+1][::-1]
            check(f["path"] == suffix and f["edges"] == _edges(suffix)
                  and f["issued"] == issued and f["expires"] == issued + (2 if direct else 30)
                  and (not direct or f["sequence"] == 1), "announcement binding")
            if previous is None:
                fresh(self.seen, f["nonce"])
            else:
                check(f["nonce"] == previous["nonce"] and
                      all(f[key][1:] == previous[key] for key in ("nodes", "edges", "node_signatures")),
                      "changed signed suffix")
            previous = f

    def links(self, nodes):
        """Read the three central links in packet order, from both peers."""
        ids = []
        for a, b in zip(nodes[2:5], nodes[3:6], strict=True):
            def active(local, peer):
                return [sid for sid, link in self.cores[local]._sessions.items()
                        if peer in (link.initiator, link.responder)]
            current = active(a, b)
            check(len(current) == 1 and current == active(b, a), "unpaired transit link")
            ids.append(current[0])
        return ids

    def leg(self, us, origin, j, kind, *, delay=None, held=None, nodes=None, lost=False):
        """Check either a whole leg, its first four hops or its last three."""
        if nodes is None:
            nodes = path(3, 0, origin if kind == 5 else 3-origin)
        check(not lost or (delay is None and held is None), "unexpected omission")
        msg, body = message(origin, j), payload(origin, j)
        request = digest(body)
        plain = body if kind == 5 else build.receipt_plaintext(origin, msg, request, 2, request)
        if held is not None:
            check(held.received == us, "resume time")
            before, after = self.waiting.pop((origin, j)), self.links(nodes)
            check(before[1] == after[1] == held.frame.fields["session"], "held central session")
            changes = [before[index] != after[index] for index in (0, 2)]
            check(changes == [self.renew, self.renew], "outer sessions during transit")
            self.changed[kind] += int(all(changes))
            self.receive(held)
            immutable = held.frame.fields["immutable"]
        for i in range(0 if held is None else 4, 7):
            a, b = nodes[i:i+2]
            flight = self.send(us, a, b, kind, delay if i == 3 else None, lost=lost and i == 3)
            f = flight.frame.fields
            check((f["sender"], f["next"], f["hop_index"]) == (a, b, i), "packet hop")
            if i == 0:
                check(f["path"] == nodes and f["edges"] == _edges(nodes)
                      and (f["rule"], f["version"]) == (connection(nodes[0], nodes[-1]), 1)
                      and (f["message"], f["request_hash"]) == (msg, request)
                      and len(f["ciphertext"]) == len(plain) + 16
                      and f["issued"] == elapsed(us)["now"] and f["expires"] == f["issued"] + 60,
                      "application packet binding")
                fresh(self.seen, f["packet"])
                fresh(self.seen, f["enc"])
                immutable = f["immutable"]
            check(f["immutable"] == immutable, "changed immutable packet")
            if lost and i == 3:
                return
            if i == 3 and delay is not None:
                self.waiting[origin, j] = self.links(nodes)
                return flight
        self.exchanges += int(kind == 6)

    def run(self, renew):
        self.renew = renew
        for a, b in _INITIAL:
            self.finish(self.begin(1_250_000 if (a, b) == (19, 13) else 100_000, a, b))
        for i in range(24):
            t, j = 2_500_000 + i*1_000_000, 2*i
            for origin in (1, 2):
                self.route(t-125_000, path(3, 0, origin))
            replies = []
            if renew:
                for position, (a, b) in enumerate(_RENEW):
                    due = t + (250_000 if position == i % 2 else 375_000)
                    replies.append(self.begin(t, a, b, due))
            paused = 5 + i % 2
            # Keep each central direction in sequence. Both DATA legs
            # must cross before either opposite-direction receipt does.
            if paused == 6:
                for origin in (1, 2):
                    self.leg(t+125_000, origin, j, 5)
            held = {origin: self.leg(t+125_000, origin, j, paused, delay=t+500_000)
                    for origin in (1, 2)}
            for reply in sorted(replies, key=lambda flight: flight.received):
                self.finish(reply)
            for origin in (1, 2):
                self.leg(t+500_000, origin, j, paused, held=held[origin])
            if paused == 5:
                for origin in (1, 2):
                    self.leg(t+500_000, origin, j, 6)
            for origin in (1, 2):
                self.leg(t+625_000, origin, j+1, 5)
                self.leg(t+625_000, origin, j+1, 6)


def review(data):
    """Validate one data-only recording. No participant is launched."""
    check(type(data) is dict and set(data) == {"schema", "mode", "roster", "frames"}
          and data["schema"] == "IPvX/ROUTE-009/transit/1" and data["mode"] in ("steady", "renew"),
          "transit recording")
    renew = data["mode"] == "renew"
    rows = data["frames"]
    check(type(rows) is list and len(rows) == (1893 if renew else 1701), "frame count")
    with ExitStack() as stack:
        replay = _Replay(view(data["roster"]), rows, stack)
        replay.run(renew)
        check(len(replay.trace) == replay.received == len(rows) and replay.queued == 48
              and replay.exchanges == 96 and len(replay.sessions) == (55 if renew else 7),
              "incomplete transit replay")
        check(not replay.waiting and all(replay.changed[k] == (24 if renew else 0) for k in (5, 6)),
              "handover count")
        central = [row for row in replay.trace if row[4] in (5, 6, 4)
                   and {row[2], row[3]} == {7, 13}]
        check(len({row[6] for row in central}) == 1, "central session changed")
        for sender in (7, 13):
            check([row[7] for row in central if row[2] == sender] == list(range(1, 121)),
                  "central direction sequence")
        return dict(mode=data["mode"], frames=len(rows), exchanges=replay.exchanges, queued=replay.queued,
                    changed_data=replay.changed[5], changed_receipt=replay.changed[6],
                    sessions=len(replay.sessions), trace=digest(canonical(replay.trace)).hex())


def baseline():
    return document(bounded(HERE/"transit-first.json", 16384))


def recording(path, mode, *, seen=None):
    raw = bounded(path, 8 << 20)
    data = document(raw)
    check(canonical(data)+b"\n" == raw and data["mode"] == mode, "noncanonical or wrong mode")
    result = review(data)
    expected = baseline()["modes"][mode]
    check(all(result[key] == expected[key] for key in ("trace", "mode", "sessions", "frames",
                                                       "exchanges", "queued")), "transit baseline")
    if seen is not None:
        keys = {key for pair in data["roster"] for key in pair}
        check(len(keys) == 84 and seen.isdisjoint(keys), "repeated public key in series")
        seen.update(keys)
    return dict(result, evidence=digest(raw).hex())


if __name__ == "__main__":
    check(len(sys.argv) == 3, "usage: transit_review.py MODE RECORDING")
    print(canonical(recording(Path(sys.argv[2]), sys.argv[1])).decode("ascii"))
