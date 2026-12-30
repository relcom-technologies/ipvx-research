"""Bootstrap -03 §6.4 and Identity §6 for the NET-001-L experiment.

Local policy, never negotiated in HELLO. Inputs are authenticated adapter
snapshots. Only TransitPolicy.edge status 1 represents _effective (consents
exactly 3, current owners, epochs and active nodes). Fixtures model this ABI.
"""
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

if Ed25519PublicKey.__module__ == "offline_libs":
    from offline_libs import check_operational_keys
else:
    from Crypto.Protocol.DH import import_x25519_public_key
    from Crypto.Signature.eddsa import import_public_key

    def check_operational_keys(signing, encryption):
        key = import_public_key(signing)
        if key.pointQ.is_point_at_infinity() or key.export_key(format="raw") != signing:
            raise ValueError("invalid signing key")
        import_x25519_public_key(encryption)

from bcp.wire import Reject, require


@dataclass(frozen=True)
class Link:
    local: int
    peer: int
    local_role: int
    peer_role: int
    forward: bytes
    reverse: bytes
    ceiling: int
    size: int = 584  # profile's largest DATA: 568 plaintext + AEAD tag
    traffic: int = 0
    versions: tuple = (None, None)


def chain_link(selection, local, peer):
    a, r, b = selection.nfts
    ar, ra, rb, br = selection.edges
    rules = {(a, r): ar, (r, a): ra, (r, b): rb, (b, r): br}
    require((local, peer) in rules, "POLICY_DENIED")
    return Link(local, peer, 2 if local == r else 1, 2 if peer == r else 1,
                rules[local, peer], rules[peer, local], 1)


def marker(port):
    if getattr(port, "publication", None) is None:
        return None  # synchronous fixture, no shared updater
    try:
        number = port._committed()
    except OSError:
        raise Reject("STATE_UNAVAILABLE") from None
    require(number is not None, "STATE_UNAVAILABLE")
    return number


def check_keys(node):
    require(node.signing_key != node.encryption_key, "POLICY_DENIED")
    try:
        check_operational_keys(node.signing_key, node.encryption_key)
    except (ValueError, TypeError):
        raise Reject("POLICY_DENIED") from None


def admit(core, link, signing, encryption_public, clock, *, point=None, frame=None, incoming=False):
    """No cached authorization. Check the same pair on first send and responses."""
    local, peer = link.local, link.peer
    require(local == core.journal.local_nft and local != peer and link.forward != link.reverse
            and link.traffic in (0, 1, 2) and 16 <= link.size <= 1500
            and 0 <= link.ceiling < 2**32, "POLICY_DENIED")
    core.journal.saved_checkpoint()  # latched conflict precedes a missing publication
    sequence = marker(core.adapter)
    start = clock()
    view = core.state(**start).view
    cp = view.packet.checkpoint
    if frame is not None:
        f = frame.fields
        point = f["checkpoint"]
        sender, recipient = (peer, local) if incoming else (local, peer)
        if frame.kind == 1:
            require(f["node"] == sender, "POLICY_DENIED")
        else:
            expected = (recipient, sender) if frame.kind == 2 else (sender, recipient)
            require((f["initiator"], f["responder"]) == expected, "POLICY_DENIED")
    require(point is None or point == cp, "STATE_UNAVAILABLE")
    for snapshot in (view.packet, view.latest):
        require(all(k in snapshot.nodes for k in (local, peer))
                and all(k in snapshot.edges for k in (link.forward, link.reverse)), "STATE_UNAVAILABLE")
    for nft, role in ((local, link.local_role), (peer, link.peer_role)):
        require(role in (1, 2), "POLICY_DENIED")
        node = view.node(nft, role=role)
        require(node.nft == nft, "POLICY_DENIED")
        check_keys(node)
        if nft == local:
            require(node.signing_key == signing.public_key().public_bytes_raw()
                    and node.encryption_key == encryption_public, "KEY_REVOKED")
    for rule, src, dst, version in ((link.forward, local, peer, link.versions[0]),
                                    (link.reverse, peer, local, link.versions[1])):
        current = view.packet.edges[rule]
        edge = view.edge(rule, current.version if version is None else version,
                         src, dst, link.traffic, link.size)
        require(edge.rule == rule and 0 < edge.version < 2**64 and 1 <= edge.traffic_mask <= 7
                and 16 <= edge.max_ciphertext <= 1500 and edge.cost <= link.ceiling, "POLICY_DENIED")
    end = clock()
    require(start["clock_trusted"] is True and end["clock_trusted"] is True
            and start["monotonic"] <= end["monotonic"] and start["now"] <= end["now"], "TIME_UNTRUSTED")
    for checkpoint in (cp, view.latest.checkpoint):
        require(checkpoint.timestamp <= start["now"], "TIME_UNTRUSTED")
        require(end["now"] - checkpoint.timestamp <= 1800, "STATE_STALE")
    if sequence is not None:
        require(sequence == core.adapter.publication_number == marker(core.adapter), "STATE_UNAVAILABLE")
    return view
