"""Serialize one relay decision with the source that orders its updates."""
from contextlib import contextmanager
from math import isfinite


class Gate:
    """Single relay event loop. Entries can also arrive from another process."""

    def __init__(self, source, relay, admit, *, receipts=False):
        if relay.queue:
            raise ValueError("unbound egress")
        self.source = source
        self.relay = relay
        self.admit = admit
        self.allowed_kinds = (5, 6) if receipts else (5,)
        self.tickets = {}
        self.last_monotonic = 0

    def discard(self):
        self.relay.queue.clear()
        self.tickets.clear()

    @contextmanager
    def _checked(self, send):
        try:
            clock = self.relay.clock()
            tick = clock["monotonic"]
            if type(tick) not in (int, float) or not isfinite(tick) or tick < self.last_monotonic:
                self.discard()
                yield "REJECT", None, clock
                return
            self.last_monotonic = tick
            with self.source.observation(send, clock["now"], trusted=clock["clock_trusted"]) as result:
                row, binding = result
                if binding is None:
                    self.discard()
                    yield row["code"], None, clock
                    return
                current = self.relay.current()
                if current.identity.hex() != row["head"]:
                    self.discard()
                    yield "MISMATCH", None, clock
                    return
                yield row["code"], binding, clock
        except BaseException:
            self.discard()
            raise

    def receive(self, send, raw):
        """Admission and the BCP checks share a single source observation."""
        with self._checked(send) as (code, binding, _):
            if binding is None:
                return code, None
            ticket = self.admit(raw)
            key = ticket["ticket"]
            if type(key) is not int or key in self.tickets or key not in self.relay.queue:
                raise ValueError("unexpected ticket")
            # Bind to the exact output from the ordinary BCP receive path.
            peer, frame = self.relay.queue[key]
            if type(frame) is not bytes:
                raise ValueError("mutable frame")
            self.tickets[key] = (binding, peer, frame)
            return "QUEUED", key

    def _pending(self, peer, raw, clock):
        # Admission authenticated the exact bytes. Only time and local
        # session state may have changed under an identical source binding.
        from bcp.wire import decode_ethernet
        relay = self.relay
        dst, src, packet = decode_ethernet(raw, relay.core.profile)
        f, now = packet.fields, clock["now"]
        if packet.kind not in self.allowed_kinds or f["sender"] != relay.n or f["next"] != peer:
            return "STALE"
        if not (0 < f["expires"]-f["issued"] <= 60 and f["issued"] <= now+5 and now <= f["expires"]):
            return "EXPIRED"
        session = relay.core._sessions.get(f["session"])
        if (session is None or relay.links.get(peer) != f["session"] or
                session.identity != f["session"] or
                {session.initiator, session.responder} != {relay.n, peer} or
                session.mac(peer) != dst or session.mac(relay.n) != src or
                now > session.expires or clock["monotonic"] > session.monotonic_deadline):
            return "SESSION_EXPIRED"
        return None

    def transmit(self, send, key):
        """Recheck the prefix and keep the source locked through the sink."""
        with self._checked(send) as (code, binding, clock):
            if binding is None:
                return code
            if type(key) is not int or key not in self.tickets:
                return "NO_TICKET"
            previous, peer, frame = self.tickets.pop(key)
            queued = self.relay.queue.get(key)
            if (previous != binding or type(queued) is not tuple or len(queued) != 2 or
                    type(queued[0]) is not int or type(queued[1]) is not bytes or
                    queued != (peer, frame)):
                self.discard()
                return "STALE"
            refusal = self._pending(peer, frame, clock)
            if refusal:
                self.discard()
                return refusal
            self.relay.send({"ticket": key})
            return "SENT"
