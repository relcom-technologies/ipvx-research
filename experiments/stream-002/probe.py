"""Verify one sampled STREAM-002 Ethernet frame against the caller's fixture."""
import hmac
from struct import Struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HEADER = Struct(">4sBBH32sQQQ")
CHUNK = 1280
OVERHEAD = 14 + HEADER.size + 12 + 16 + 32


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def mac(n):
    return b"\x02\0\0\0\0" + bytes([n])


def decode(raw: bytes, *, path: tuple, key: bytes, secret: bytes, context: bytes,
           total: int, kind: int, hop: int, sequence: int) -> dict:
    """Use the directed path and expected next sequence supplied by the replay.

    The caller tracks sequence and nonce history and compares the final digest
    with the complete stream. One sample cannot establish those properties.
    """
    check(type(path) is tuple and len(path) == 8 and
          all(type(n) is int and 1 <= n <= 255 for n in path) and len(set(path)) == 8, "path")
    check(all(type(x) is bytes and len(x) == 32 and any(x) for x in (key, secret, context)),
          "key or context")
    check(type(total) is int and 1 <= total <= 1_000_000_000, "stream length")
    check(type(kind) is int and kind in (1, 2) and type(hop) is int and 0 <= hop < 7 and
          type(sequence) is int and 0 < sequence < 2**64, "expected frame")
    check(type(raw) is bytes and OVERHEAD <= len(raw) <= OVERHEAD+CHUNK, "frame length")
    check(hmac.compare_digest(raw[-32:], hmac.digest(key, raw[:-32], "sha256")), "link HMAC")
    check(raw[:14] == mac(path[hop+1])+mac(path[hop])+b"\x88\xb6", "Ethernet")
    header = raw[14:14+HEADER.size]
    magic, label, index, count, scope, first, offset, seq = HEADER.unpack(header)
    check((magic, label, index, scope, seq) == (b"IXB2", kind, hop, context, sequence), "header")
    check(1 <= count <= 8 and first % CHUNK == 0 and first+(count-1)*CHUNK < total, "batch")
    end = min(first+count*CHUNK, total)
    if kind == 1:
        check(first <= offset < end and offset % CHUNK == 0, "chunk offset")
        size = min(CHUNK, total-offset)
    else:
        check(offset == end, "cumulative acknowledgement")
        size = 32 if end == total else 0
    check(len(raw) == OVERHEAD+size, "payload length")

    sealed = raw[14+HEADER.size:-32]
    # Relays change hop and sequence. All other header bytes are end-to-end AAD.
    aad = header[:5]+header[6:56]
    try:
        plain = AESGCM(secret).decrypt(sealed[:12], sealed[12:], aad)
    except InvalidTag:
        raise ValueError("GCM tag") from None
    return dict(first=first, offset=offset, count=count, plain=plain, sealed=sealed)
