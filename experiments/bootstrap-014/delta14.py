"""Reconstruct one IXU2 withdrawal from an installed H2 in BOOTSTRAP-014.

Only the signed H3 is new. The selector and support digest are hints.
The optimization assumes unchanged, fixed test names and device keys,
trusted local commissioning and a single serialized reader. It neither
rotates keys nor prescribes how to recover from a signed conflict.
"""
from pathlib import Path
import sqlite3
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/"bootstrap-013"))
from notice14 import NoticeReader, SUPPORT, pack_notice
from ledger13 import _keys, _proofs
from audit7 import EPOCH, LABELS, commitment, ether, permissions, provision, registry
from bootstrap import BODY, digest, require, validate
from link_record import UPDATE

DOMAIN = b"IPvX/BOOTSTRAP-014/support\0"
CERT = BODY.size+1+3*64


def _third(cert):
    require(len(cert) == CERT and cert[BODY.size] == 13
            and BODY.unpack_from(cert)[2:4] == (3, EPOCH+4), "H3 profile")


def pack_delta(relay: int, frame: bytes) -> bytes:
    """Project the issuer's complete IXU2. Authentication belongs to the reader."""
    cert = pack_notice(relay, frame)[18:]
    _third(cert)
    require(frame[19] in (1, 2), "withdrawal selector")
    return ether(relay)+b"IXD4"+frame[19:20]+digest(DOMAIN+frame[-SUPPORT:])+cert


def _check_support(pins, old, new, support, selector):
    pairs, proofs = support[:256], support[256:]
    keys = _keys(pairs)
    if (not all(map(any, keys)) or len(set(pins.witnesses+keys)) != 12
            or tuple(digest(pairs[i:i+64]) for i in range(0, 256, 64)) != pins.devices):
        return False
    root, expected = _proofs(pins)
    if proofs != expected or old.root != root or new.root != root:
        return False
    rows = [[keys[i].hex(), keys[i+1].hex()] for i in range(0, 8, 2)]
    withdrawn = [selector, 3-selector]
    prior, latest = registry(rows), registry(rows, withdrawn)
    if old.state != commitment(prior) or new.state != commitment(latest):
        return False
    names = dict(zip(LABELS.values(), (proofs[:150], proofs[150:]), strict=True))
    permissions(old, prior, pins, names, None)
    permissions(new, latest, pins, names, withdrawn)
    return True


def _recover(reader, delta, cache):
    relay = reader.relay
    slot = relay.n
    link = ether(slot)
    require(type(delta) is bytes and len(delta) == 51+CERT
            and delta.startswith(link+b"IXD4"), "delta envelope")
    cert = delta[51:]
    _third(cert)
    # Commit the authenticated target before inspecting either untrusted hint.
    new = reader.notice(link+b"IXN4"+cert)
    now, target, identity = reader._time()
    require((target, identity) == (3, new.identity), "superseded H3")
    old = relay.port.current(now=now, trusted=True)
    installed = relay.core.state.latest.checkpoint
    require(old.height == installed.number == 2 and old.timestamp == EPOCH+3
            and old.identity == installed.block_hash == new.predecessor
            and old.state == installed.state_root and old.timestamp == installed.timestamp,
            "H2 predecessor or installation conflict")

    prefix = link+UPDATE.pack(b"IXU2", slot, 0, CERT)
    if (type(cache) is not bytes or len(cache) != len(prefix)+CERT+SUPPORT
            or not cache.startswith(prefix)):
        return None
    cached = cache[len(prefix):-SUPPORT]
    if cached[BODY.size] != 14 or BODY.unpack_from(cached)[2:4] != (2, EPOCH+3):
        return None
    previous = validate(relay.port.pins, cached)
    if previous != old:
        # Feed a genuine competing statement through the same conflict latch.
        reader.notice(link+b"IXN4"+cached)
        raise ValueError("signed H2 conflict")

    selector, support = delta[18], cache[-SUPPORT:]
    if selector not in (1, 2) or delta[19:51] != digest(DOMAIN+support):
        return None
    if not _check_support(provision.parse(reader.local), old, new, support, selector):
        return None
    frame = link+UPDATE.pack(b"IXU2", slot, selector, CERT)+cert+support
    require(reader.update(frame) == "INSTALLED", "incomplete update")
    return frame


def attempt(reader: NoticeReader, delta: bytes, cache: bytes | None) -> bytes | None:
    """Return installed IXU2 bytes or None while awaiting complete H3.

    A bad signature, conflict or storage fault is an error, never a cache miss.
    """
    try:
        return _recover(reader, delta, cache)
    except sqlite3.Error:
        reader.failed = True
        raise
