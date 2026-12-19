"""STREAM-013 local pair choice. Admission and live path checks belong to the caller."""
from io import BytesIO
import sys
from typing import NamedTuple


MAX_OFFERS = 256
MAX_HOPS = 7
MAX_DOCUMENT = 2 + MAX_OFFERS * (10 + 32 * (MAX_HOPS + 1) + 40 * MAX_HOPS + 32)


class _Path(NamedTuple):
    # Tuple order is the specified forward ordering. The mask is never a tie-breaker.
    cost: int
    hops: int
    nodes: tuple
    edges: tuple
    session: bytes


def _decode(raw):
    if type(raw) is not bytes or len(raw) > MAX_DOCUMENT:
        raise ValueError("invalid ranking document")
    stream = BytesIO(raw)

    def take(size):
        data = stream.read(size)
        if len(data) != size:
            raise ValueError("truncated ranking document")
        return data

    def uint(size):
        return int.from_bytes(take(size), "big")

    count = uint(2)
    if count > MAX_OFFERS:
        raise ValueError("too many offers")
    offers = []
    identities = set()
    endpoints = None
    for index in range(count):
        mask, cost, hops = uint(1), uint(8), uint(1)
        if mask not in (1, 3) or not 1 <= hops <= MAX_HOPS or cost > hops * (2**32 - 1):
            raise ValueError("invalid mask, hop count or cost")
        nodes = tuple(uint(32) for _ in range(hops + 1))
        if 0 in nodes or len(set(nodes)) != len(nodes):
            raise ValueError("expected distinct positive nodes")
        pair = nodes[0], nodes[-1]
        if endpoints is not None and pair != endpoints:
            raise ValueError("inconsistent endpoints")
        endpoints = pair
        edges = tuple((take(32), uint(8)) for _ in range(hops))
        session = take(32)
        identity = nodes, edges, session
        if identity in identities:
            raise ValueError("duplicate forward route")
        identities.add(identity)
        offers.append((_Path(cost, hops, nodes, edges, session), index, mask))
    if stream.read(1):
        raise ValueError("trailing bytes")
    return offers


def select(raw: bytes) -> bytes:
    """Return original indices, a zero byte for no pair, or raise on invalid input."""
    ranked = sorted(_decode(raw))
    for primary, i, _ in ranked:
        interior = set(primary.nodes[1:-1])
        for backup, j, mask in ranked:
            if mask == 3 and backup.nodes != primary.nodes and interior.isdisjoint(backup.nodes[1:-1]):
                return b"\x01" + i.to_bytes(2, "big") + j.to_bytes(2, "big")
    return b"\x00"


def encode(offers) -> bytes:
    """Serialize a sequence of (mask, path) pairs from local admission."""
    def uint(value, size):
        if type(value) is not int or not 0 <= value < 1 << (size * 8):
            raise ValueError("integer outside its unsigned field")
        return value.to_bytes(size, "big")

    def opaque(value):
        if type(value) is not bytes or len(value) != 32:
            raise ValueError("expected 32 opaque bytes")
        return value

    if len(offers) > MAX_OFFERS:
        raise ValueError("too many offers")
    data = bytearray(uint(len(offers), 2))
    for mask, path in offers:
        data += uint(mask, 1) + uint(path.cost, 8) + uint(path.hops, 1)
        if len(path.nodes) != path.hops + 1 or len(path.edges) != path.hops:
            raise ValueError("inconsistent path length")
        for node in path.nodes:
            data += uint(node, 32)
        for rule, version in path.edges:
            data += opaque(rule) + uint(version, 8)
        data += opaque(path.session)
    raw = bytes(data)
    _decode(raw)  # Apply the same semantic checks to local projections.
    return raw


if __name__ == "__main__":
    try:
        decision = select(sys.stdin.buffer.read(MAX_DOCUMENT + 1))
    except ValueError:
        sys.exit(1)
    sys.stdout.buffer.write(decision)
