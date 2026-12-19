"""One outstanding handshake per configured link, for a serialized router event loop."""


class SupersededAttempt(Exception):
    """The verified handshake does not answer the current local attempt."""


class Attempts:
    def __init__(self, peers):
        self._slots = dict.fromkeys(peers)

    def start(self, peer, reply, binding):
        if peer not in self._slots:
            raise KeyError(peer)
        self._slots[peer] = (reply, binding)

    def require(self, peer, reply, binding):
        if self._slots.get(peer) != (reply, binding):
            raise SupersededAttempt

    def complete(self, peer, reply, binding):
        self.require(peer, reply, binding)
        self._slots[peer] = None
