"""BOOTSTRAP-013 offline registry. Assumes trusted persistent storage and one writer."""
from pathlib import Path
import sqlite3
from struct import Struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"bootstrap-007"))
from audit7 import EPOCH, LABELS, RECORD, commitment, ether, owner, prove, provision, registry
from bootstrap import Pins, digest, require, validate

HEADER = Struct(">4sBBH")


def _keys(raw):
    return tuple(raw[i:i+32] for i in range(0, len(raw), 32))


def _proofs(pins):
    leaves = {label: RECORD.pack(1, EPOCH, EPOCH+300, n.to_bytes(32, "big"), owner(n), 1)
              for n, label in LABELS.items()}
    (root, one), (other, two) = [
        prove(leaves, label, profile=pins.profile, namespace=pins.namespace) for label in leaves]
    require(root == other and len(one) == len(two) == 150, "name proofs")
    return root, one+two


def _attestation(height, identity):
    require(type(height) is int and 1 <= height <= 8 and
            type(identity) is bytes and len(identity) == 32 and any(identity), "attestation")


def _floor(ms):
    require(type(ms) is int and 0 <= ms <= 30000, "clock floor")


class Ledger:
    """Keep signed registry evidence separate from a caller-verified time round.

    Neither storing a frame nor recording a clock observation grants permission.
    A fresh clock bound and a matching installed checkpoint are checked at use.
    """

    def __init__(self, path: Path, local: bytes, relay: int, clock_keys: bytes, *, create=False):
        require(type(create) is bool and type(relay) is int and relay in (3, 4), "commissioning")
        self.pins = provision.parse(local)
        require(type(clock_keys) is bytes and len(clock_keys) == 128, "clock keys")
        self.keys = self.pins.witnesses+_keys(clock_keys)
        require(len(set(self.keys)) == 8 and all(map(any, self.keys)), "clock keys")
        self.binding = digest(b"IPvX/BOOTSTRAP-013/ledger\0"+local+bytes([relay])+clock_keys)
        self.relay = relay
        self.trust = Pins(self.pins.profile, 0, self.pins.start, self.pins.witnesses)
        self.root, self.proofs = _proofs(self.pins)
        self.known = {}
        self.pairs = None
        if create:
            with path.open("xb"):
                pass
        require(path.is_file() and not path.is_symlink(), "ledger file")
        self.db = sqlite3.connect(path.resolve(strict=True).as_uri()+"?mode=rw", uri=True, timeout=0)
        try:
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("PRAGMA locking_mode=EXCLUSIVE")
            with self.db:
                self.db.execute("BEGIN EXCLUSIVE")
                if create:
                    self.db.execute("""CREATE TABLE meta (
                        binding BLOB, seen INTEGER, installed INTEGER, floor INTEGER,
                        attested INTEGER, identity BLOB, conflict INTEGER)""")
                    self.db.execute("INSERT INTO meta VALUES (?, 0, 0, 0, 0, X'', 0)", (self.binding,))
                    self.db.execute("CREATE TABLE evidence (height INTEGER PRIMARY KEY, frame BLOB)")
                self._restore()
        except BaseException:
            self.close()
            raise

    def close(self):
        self.db.close()

    def _meta(self):
        rows = self.db.execute("""SELECT binding, seen, installed, floor, attested, identity, conflict
                                  FROM meta""").fetchmany(2)
        require(len(rows) == 1, "ledger metadata")
        binding, seen, installed, floor, attested, identity, conflict = rows[0]
        require(binding == self.binding, "commissioning mismatch")
        require(type(conflict) is int and conflict == 0, "registry conflict")
        require(type(seen) is int and 0 <= seen <= 255 and type(installed) is int and
                0 <= installed <= 8 and (installed > 0) == bool(seen) and
                seen & ((1 << installed)-1) == (1 << installed)-1, "registry counters")
        _floor(floor)
        if attested:
            _attestation(attested, identity)
        else:
            require(type(attested) is int and attested == 0 and identity == b"", "empty attestation")
        return seen, installed, floor, attested, identity

    def _restore(self):
        seen, *_ = self._meta()
        found = 0
        for height, raw in self.db.execute("SELECT height, frame FROM evidence ORDER BY height"):
            head, selector, pairs = self._check(raw)
            require(height == head.height and height not in self.known and self._consistent(head),
                    "saved history")
            self.pairs = pairs
            self.known[height] = head, selector
            found |= 1 << (height-1)
        require(seen == found, "incomplete history")

    def _check(self, raw):
        require(type(raw) is bytes and len(raw) in (1003, 939), "frame size")
        magic, relay, selector, size = HEADER.unpack_from(raw, 14)
        require(raw[:14] == ether(self.relay) and magic == b"IXU2" and relay == self.relay and
                selector in (0, 1, 2) and len(raw) == 22+size+556, "addressed update")
        head = validate(self.trust, raw[22:22+size])
        if head.height == 1:
            require(size == 425 and selector == 0 and head.timestamp == EPOCH, "initial checkpoint")
        else:
            require(2 <= head.height <= 8 and size == 361 and EPOCH < head.timestamp <= EPOCH+21,
                    "checkpoint range")
        pairs = raw[-556:-300]
        require(self.pairs is None or self.pairs == pairs, "device change")
        require(tuple(digest(pairs[i:i+64]) for i in range(0, 256, 64)) == self.pins.devices,
                "device pins")
        devices = _keys(pairs)
        require(all(map(any, devices)) and len(set(self.keys+devices)) == 16, "device keys")
        rows = [[devices[i].hex(), devices[i+1].hex()] for i in range(0, 8, 2)]
        state = registry(rows, [selector, 3-selector] if selector else None)
        require(head.registry == self.pins.namespace and head.state == commitment(state) and
                head.root == self.root and raw[-300:] == self.proofs, "signed state or proofs")
        return head, selector, pairs

    def _consistent(self, head):
        if head.height == 1 and head.predecessor != self.pins.start:
            return False
        for height, (other, _) in self.known.items():
            if height == head.height:
                if other.identity != head.identity:
                    return False
            else:
                lo, hi = (other, head) if height < head.height else (head, other)
                if lo.timestamp >= hi.timestamp or (
                        hi.height == lo.height+1 and hi.predecessor != lo.identity):
                    return False
        return True

    def put(self, raw: bytes):
        """Check even old or repeated updates. Only this presentation can install its height."""
        seen, installed, *_ = self._meta()
        head, selector, pairs = self._check(raw)
        h = head.height
        require(installed or h == 1, "missing initial checkpoint")
        if not self._consistent(head):
            # Commit the refusal before reporting it to the caller.
            with self.db:
                self.db.execute("UPDATE meta SET conflict=1")
            raise ValueError("registry conflict")
        with self.db:
            if h not in self.known:
                self.db.execute("INSERT INTO evidence VALUES (?, ?)", (h, raw))
            if h == installed+1:
                installed = h
            self.db.execute("UPDATE meta SET seen=?, installed=?", (seen | (1 << (h-1)), installed))
        self.pairs = pairs
        self.known[h] = head, selector

    def advance(self, ms: int):
        _floor(ms)
        require(ms >= self._meta()[2], "clock regression")
        with self.db:
            self.db.execute("UPDATE meta SET floor=?", (ms,))

    def attest(self, ms: int, height: int, identity: bytes):
        """Persist only the caller's verified clock evidence, never registry material."""
        _floor(ms)
        _attestation(height, identity)
        _, _, floor, old, prior = self._meta()
        require(ms >= floor and (height > old or (height == old and identity == prior)),
                "clock regression or conflict")
        with self.db:
            self.db.execute("UPDATE meta SET floor=?, attested=?, identity=?", (ms, height, identity))

    def state(self):
        seen, installed, floor, attested, identity = self._meta()
        head, selector = self.known.get(installed, (None, 0))
        return dict(target=seen.bit_length(), installed=installed,
                    identity=head.identity.hex() if head else "",
                    timestamp=(head.timestamp-EPOCH)*1000 if head else 0,
                    selector=selector, floor=floor, attested=attested, attested_id=identity.hex())
