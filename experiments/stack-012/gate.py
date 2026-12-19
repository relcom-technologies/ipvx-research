"""Serialize one relay decision with the source that orders its updates."""
from contextlib import contextmanager


class Gate:
    """Single relay event loop. Entries can also arrive from another process."""

    def __init__(self, source, relay, admit):
        if relay.queue:
            raise ValueError("unbound egress")
        self.source = source
        self.relay = relay
        self.admit = admit
        self.tickets = {}

    def discard(self):
        self.relay.queue.clear()
        self.tickets.clear()

    @contextmanager
    def _checked(self, send):
        try:
            clock = self.relay.clock()
            with self.source.observation(send, clock["now"], trusted=clock["clock_trusted"]) as result:
                row, binding = result
                if binding is None:
                    self.discard()
                    yield row["code"], None
                    return
                current = self.relay.current()
                if current.identity.hex() != row["head"]:
                    self.discard()
                    yield "MISMATCH", None
                    return
                yield row["code"], binding
        except BaseException:
            self.discard()
            raise

    def receive(self, send, raw):
        """Admission and the BCP checks share a single source observation."""
        with self._checked(send) as (code, binding):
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

    def transmit(self, send, key):
        """Recheck the prefix and keep the source locked through the sink."""
        with self._checked(send) as (code, binding):
            if binding is None:
                return code
            if type(key) is not int or key not in self.tickets:
                return "NO_TICKET"
            previous, peer, frame = self.tickets.pop(key)
            queued = self.relay.queue.get(key)
            if (previous != binding or type(queued) is not tuple or len(queued) != 2 or
                    type(queued[0]) is not int or type(queued[1]) is not bytes or
                    queued != (peer, frame)):
                self.relay.queue.pop(key, None)
                return "STALE"
            self.relay.send({"ticket": key})
            return "SENT"
