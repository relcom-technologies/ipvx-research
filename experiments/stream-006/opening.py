"""IXO3 opaque-file opening inside authenticated BCP 0.2 DATA and RECEIPT.

The caller verifies the peers, routes, policy, BCP identities and packet bindings.
Contexts are SHA-256 hashes of the authenticated immutable DATA packets in lane
order. Only validate() checks the complete pair for use by a bulk endpoint.
"""
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import Path
from struct import Struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from bcp.build import receipt_plaintext


_OPEN = Struct(">4s16sQ32s32s32sB3x")


@dataclass(frozen=True, slots=True)
class Manifest:
    stream: bytes
    total: int
    digest: bytes
    data: bytes = field(repr=False)
    ack: bytes = field(repr=False)


def _fixed(value, size):
    return type(value) is bytes and len(value) == size


def _nonzero(value):
    return _fixed(value, 32) and any(value)


def encode(stream: bytes, total: int, digest: bytes, data: bytes, ack: bytes, lane: int) -> bytes:
    if not (_fixed(stream, 16) and any(stream) and type(total) is int and 1 <= total <= 10**9
            and _fixed(digest, 32) and _nonzero(data) and _nonzero(ack) and data != ack
            and type(lane) is int and lane in (0, 1)):
        raise ValueError("invalid IXO3 manifest")
    return _OPEN.pack(b"IXO3", stream, total, digest, data, ack, lane)


def parse(raw: bytes, lane: int) -> Manifest:
    if not _fixed(raw, _OPEN.size):
        raise ValueError("invalid IXO3 length")
    _, stream, total, digest, data, ack, _ = _OPEN.unpack(raw)
    # Canonical re-encoding checks the tag, expected lane and all three reserved bytes.
    if encode(stream, total, digest, data, ack, lane) != raw:
        raise ValueError("noncanonical or misplaced IXO3 opening")
    return Manifest(stream, total, digest, data, ack)


def identity(raw: bytes) -> tuple[bytes, bytes]:
    if not _fixed(raw, _OPEN.size):
        raise ValueError("invalid IXO3 length")
    parse(raw, raw[124])
    return sha256(b"IPvX/IXO3/open\0" + raw).digest(), sha256(raw).digest()


def ready(c0: bytes, c1: bytes) -> bytes:
    """Compute the ordered pair commitment for a lane 1 receipt."""
    if not (_nonzero(c0) and _nonzero(c1) and c0 != c1):
        raise ValueError("invalid IXO3 contexts")
    return sha256(b"IPvX/IXO3/ready\0" + c0 + c1).digest()


def receipt(source: int, raw: bytes, contexts: tuple[bytes, ...]) -> bytes:
    """Construct the expected receipt plaintext. Lane 0 only stages an opening."""
    if type(source) is not int or not 0 < source < 2**256:
        raise ValueError("invalid IXO3 source")
    message, request = identity(raw)
    if type(contexts) is not tuple or len(contexts) != raw[124] + 1 or not _nonzero(contexts[0]):
        raise ValueError("invalid IXO3 receipt scope")
    if len(contexts) == 1:
        return receipt_plaintext(source, message, request, 1)
    return receipt_plaintext(source, message, request, 2, ready(*contexts))


def validate(source: int, opens: tuple[bytes, bytes], contexts: tuple[bytes, bytes],
             receipts: tuple[bytes, bytes]) -> tuple[Manifest, Manifest]:
    if not all(type(pair) is tuple and len(pair) == 2 for pair in (opens, contexts, receipts)):
        raise ValueError("incomplete IXO3 pair")
    a, b = parse(opens[0], 0), parse(opens[1], 1)
    if (a.stream, a.total, a.digest) != (b.stream, b.total, b.digest):
        raise ValueError("different IXO3 objects")
    if len({a.data, a.ack, b.data, b.ack}) != 4:
        raise ValueError("repeated IXO3 content key")
    for lane, raw in enumerate(opens):
        expected = receipt(source, raw, contexts[:lane+1])
        if type(receipts[lane]) is not bytes or receipts[lane] != expected:
            raise ValueError("mismatched IXO3 receipt")
    return a, b
