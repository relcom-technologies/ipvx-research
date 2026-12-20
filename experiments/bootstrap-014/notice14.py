"""IXN4 carries a signed checkpoint alone. Only a full IXU2 can install it."""
from pathlib import Path
import sqlite3
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/name) for name in ("bootstrap-007", "bootstrap-011")]
from audit7 import EPOCH, ether, provision
from bootstrap import BODY, Head, Pins, fresh, require, validate
from link11 import Reader
from link_record import PROOF, UPDATE

CERT_SIZES = (BODY.size+1+3*64, BODY.size+1+4*64)
SUPPORT = 4*64+2*PROOF


def _link(relay):
    require(type(relay) is int and relay in (3, 4), "relay")
    return ether(relay)


def _pins(local):
    p = provision.parse(local)
    return Pins(p.profile, 0, p.start, p.witnesses), p.namespace


def _range(height, timestamp):
    require(2 <= height <= 8 and EPOCH < timestamp <= EPOCH+21, "notice range")


def pack_notice(relay: int, frame: bytes) -> bytes:
    """Project a complete, addressed update. The receiver verifies the certificate."""
    link = _link(relay)
    start = len(link)+UPDATE.size
    require(type(frame) is bytes and len(frame) >= start and frame.startswith(link), "link")
    tag, slot, selector, size = UPDATE.unpack_from(frame, len(link))
    require(tag == b"IXU2" and slot == relay and selector in (0, 1, 2)
            and size in CERT_SIZES and len(frame) == start+size+SUPPORT, "update")
    cert = frame[start:start+size]
    mask = cert[BODY.size]
    require(cert[:4] == b"IXB1" and mask < 16
            and size == BODY.size+1+64*mask.bit_count(), "certificate")
    _range(*BODY.unpack_from(cert)[2:4])
    return link+b"IXN4"+cert


def parse_notice(local: bytes, relay: int, raw: bytes) -> Head:
    """Check all signatures without guessing policy from an opaque commitment."""
    prefix = _link(relay)+b"IXN4"
    require(type(raw) is bytes and len(raw)-len(prefix) in CERT_SIZES
            and raw.startswith(prefix), "notice")
    pins, namespace = _pins(local)
    head = validate(pins, raw[len(prefix):])
    require(head.registry == namespace, "registry")
    _range(head.height, head.timestamp)
    return head


class NoticeReader(Reader):
    """Share the persisted frontier and conflict latch with the ordinary update path."""

    def __init__(self, relay_actor, local: bytes):
        _link(relay_actor.n)
        require(_pins(local) == (relay_actor.port.pins, relay_actor.namespace), "commissioning")
        self.local = local
        super().__init__(relay_actor)

    def notice(self, raw: bytes) -> Head:
        try:
            now, _, _ = self._time()
            head = parse_notice(self.local, self.relay.n, raw)
            fresh(head, now, True)
            self._remember(head)
            return head
        except sqlite3.Error:
            self.failed = True
            raise
