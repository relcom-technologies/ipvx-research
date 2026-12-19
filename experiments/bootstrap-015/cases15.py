"""Deterministic public IXQ5 test inputs. Never use these keys on a network."""
from hashlib import sha256

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


DOMAIN = b"IPvX/BOOTSTRAP-015/request\0"


def _sample(slot, attempt, identity, key, *, tag=b"IXQ5", link=None, domain=DOMAIN):
    if link is None:
        link = bytes((2, 1, 0, 0, 0, 5, 2, 1, 0, 0, 0, slot, 0x88, 0xb5))
    local = bytes([slot])+key.public_key().public_bytes_raw()+identity
    body = link+tag+bytes([attempt])+identity
    return local+body+key.sign(domain+body)


def _controls(keys, ids):
    a = _sample(3, 1, ids[0], keys[0])
    b = _sample(4, 2, ids[1], keys[1])
    # EOF, incomplete signature, trailing octet and two frames in one input.
    yield b""
    yield a[:-1]
    yield b+b"\0"
    yield a+b[65:]

    # A genuine request paired with the wrong trusted local material.
    yield b"\x04"+a[1:]
    yield b[:1]+bytes(32)+b[33:]
    yield a[:1]+b[1:33]+a[33:]
    yield b[:33]+a[33:65]+b[65:]

    # Sign the following malformed records with the correct fixture key.
    # This separates field checks from signature verification.
    for slot in (2, 5):
        yield _sample(slot, 3, ids[1], keys[1])
    yield _sample(4, 1, bytes(32), keys[2])
    for attempt in (0, 4, 255):
        yield _sample(3, attempt, ids[2], keys[2])
    yield _sample(4, 3, ids[3], keys[3], tag=b"IXQ4")
    for offset in (0, 5, 6, 11, 13):
        link = bytearray(a[65:79])
        link[offset] ^= 1
        yield _sample(3, 1, ids[0], keys[0], link=bytes(link))

    # Domain binding, coverage of the link and attempt, and signature bytes.
    yield _sample(3, 3, ids[0], keys[0], domain=DOMAIN[:-1])
    yield b[:116]+keys[1].sign(DOMAIN+b[79:116])
    yield a[:83]+b"\x02"+a[84:]
    yield a[:-1]+bytes([a[-1] ^ 1])


def cases():
    """Return pairs of input bytes and the raw accepted attempt, or None."""
    keys = [Ed25519PrivateKey.from_private_bytes(
        sha256(b"IPvX/BOOTSTRAP-015/public-fixture/"+bytes([i])).digest()) for i in range(4)]
    # Nonzero applies to the whole identity. Leading or trailing zeros are legal.
    ids = [sha256(b"IXQ5/example").digest(), bytes(range(32)),
           bytes(31)+b"\x01", b"\x01"+bytes(31)]
    rows = [(_sample(slot, attempt, identity, key), bytes([attempt]))
            for identity, key in zip(ids, keys, strict=True)
            for slot in (3, 4) for attempt in (1, 2, 3)]
    rows.extend((raw, None) for raw in _controls(keys, ids))
    if len(rows) != 48 or len(dict(rows)) != 48:
        raise ValueError("incomplete or repeated IXQ5 example")
    return sorted(rows, key=lambda row: sha256(row[0]).digest())
