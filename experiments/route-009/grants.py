"""An alternative admission rule for the single unsent ROUTE-009 block."""
from gap import Outbox, Reject, require
from bcp import build

# Phase 2 with the 32-byte request digest as result, including the AEAD tag.
RECEIPT_SIZE = len(build.receipt_plaintext(1, bytes(32), bytes(32), 2, bytes(32)))+16


class PairedOutbox(Outbox):
    """Pin C and both directions, but revalidate permissions at the newest L.

    The caller publishes every observed L under the endpoint lock and wakes
    this box on every publication. The trusted adapter must verify ancestry.
    A successful start still requires the remote endpoint to choose and
    authorize the return path independently.
    """

    def __init__(self, flow, receipt_connection):
        super().__init__(flow)
        self.receipt_connection = receipt_connection

    def _context(self):
        flow = self.flow
        core = flow.core
        require(core.state is not None, "STATE_UNAVAILABLE")
        return (core.profile, core.local_nft, flow.destination, flow.connection,
                core.state.packet, self.receipt_connection)

    def _check_grants(self, state, a, b, size):
        super()._check_grants(state, a, b, size)
        self._grant(state, self.receipt_connection, b, a, 1, RECEIPT_SIZE)

    def _can_start(self, route):
        # The forward choice was checked against current sessions and
        # permissions by Flow.initial. Check the same links in reverse.
        state = self.flow.core.state
        grant = state.packet.connections[self.receipt_connection[0]]
        nodes = route.nodes[::-1]
        edges = []
        rules = sorted(grant.allowed_edges)
        for src, dst in zip(nodes, nodes[1:]):
            for rule in rules:
                e = state.packet.edges.get(rule)
                if e is None or (e.source, e.destination) != (src, dst):
                    continue
                try:
                    state.edge(rule, e.version, src, dst, 1, RECEIPT_SIZE)
                except Reject as err:
                    if err.code != "POLICY_DENIED":
                        raise
                    continue
                edges.append((rule, e.version))
                break
            else:
                return False
        try:
            state.authorize_path(nodes, tuple(edges), connection=self.receipt_connection,
                                 traffic=1, size=RECEIPT_SIZE, max_hops=len(edges))
        except Reject as err:
            if err.code != "POLICY_DENIED":
                raise
            return False
        return True
