"""Private, single-writer resume state for one authenticated STREAM-001 transfer.

A completed BCP receipt may leave the destination only after accept returns.
The caller supplies a trusted binding, journal, monotonic clock and local key.
"""
import hashlib
import hmac
import json
import os
import stat

from file_transfer import FileSender, PAGE, file_hash
from transfer import ACK, CHUNK, HEADER, WINDOW, Receiver, digest, message_id, need


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class Cursor:
    """One bounded, authenticated row in the same full-sync database as BCP."""

    def __init__(self, journal, key, binding, source, destination, role, hook=lambda phase: None):
        need(type(key) is bytes and len(key) == 32 and any(key), "local secret")
        need(type(binding) is bytes and len(binding) == 32 and any(binding), "binding")
        need(role in ("tx", "rx") and source != destination, "role")
        self.source = source.to_bytes(32, "big")
        self.destination = destination.to_bytes(32, "big")
        scope = b"IPvX/STACK-003/v1\0"+binding+self.source+self.destination+role.encode()
        self.key = hmac.digest(key, scope, "sha256")
        self.db = journal.db
        need(self.db.execute("PRAGMA synchronous").fetchone() == (2,), "unsafe sync")
        self.hook = hook
        self.tag = None

    def load(self):
        row = self.db.execute("SELECT payload, tag FROM stream WHERE id=1").fetchone()
        need(row is not None, "missing cursor")
        raw, tag = row
        need(type(raw) is bytes and len(raw) <= 4096 and type(tag) is bytes and
             hmac.compare_digest(hmac.digest(self.key, raw, "sha256"), tag), "invalid cursor")
        self.tag = tag
        return json.loads(raw)

    def store(self, manifest, **state):
        identity, total, checksum = manifest
        data = dict(state, identity=identity.hex(), size=total, checksum=checksum.hex())
        raw = json.dumps(data, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
        need(len(raw) <= 4096, "cursor size")
        tag = hmac.digest(self.key, raw, "sha256")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            if self.tag is None:
                self.db.execute("CREATE TABLE stream(id INTEGER PRIMARY KEY CHECK(id=1), payload BLOB, tag BLOB)")
                self.db.execute("INSERT INTO stream VALUES(1,?,?)", (raw, tag))
            else:
                changed = self.db.execute("UPDATE stream SET payload=?, tag=? WHERE id=1 AND tag=?",
                                          (raw, tag, self.tag))
                need(changed.rowcount == 1, "cursor changed")
            self.hook("during-commit")
            self.db.execute("COMMIT")
            self.tag = tag
        finally:
            if self.db.in_transaction:
                self.db.execute("ROLLBACK")

    def delivered(self, raw):
        row = self.db.execute("SELECT request FROM deliveries WHERE source=? AND message=?",
                              (self.source, message_id(raw))).fetchone()
        need(row == (digest(raw),), "missing BCP delivery")

    def acknowledged(self, raw, ack):
        row = self.db.execute("""SELECT q.destination,q.request,q.plaintext,r.phase,r.result
            FROM requests q JOIN receipts r USING(source,message) WHERE source=? AND message=?""",
            (self.source, message_id(raw))).fetchone()
        need(row == (self.destination, digest(raw), raw, 2, digest(ack)), "missing BCP receipt")


def manifest(state):
    return bytes.fromhex(state["identity"]), state["size"], bytes.fromhex(state["checksum"])


class Prefix:
    """All file names are fixed locally. Only an authenticated prefix survives."""

    def __init__(self, root, reopen):
        info = root.lstat()
        need(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
             and stat.S_IMODE(info.st_mode) == 0o700, "private directory")
        self.stage, self.target = root/"receiving", root/"output"
        flags = os.O_RDWR | os.O_NOFOLLOW
        if not reopen:
            flags |= os.O_CREAT | os.O_EXCL
            need(not os.path.lexists(self.target), "target exists")
        self.file = os.fdopen(os.open(self.stage, flags, 0o600), "r+b", buffering=0)
        self.length = 0
        self.hash = hashlib.sha256()

    def __len__(self):
        return self.length

    def __getitem__(self, key):
        return os.pread(self.file.fileno(), key.stop-key.start, key.start)

    def extend(self, body):
        need(os.pwrite(self.file.fileno(), body, self.length) == len(body), "short write")
        self.hash.update(body)
        self.length += len(body)

    def sync(self):
        os.fsync(self.file.fileno())

    def publish(self, hook):
        hook("before-link")
        try:
            os.link(self.stage, self.target, follow_symlinks=False)
        except FileExistsError:
            need(os.path.samestat(self.target.lstat(), os.fstat(self.file.fileno())), "target collision")
        hook("after-link")
        sync_directory(self.target.parent)


class DurableReceiver(Receiver):
    def __init__(self, cursor, root, initial=None):
        self.cursor = cursor
        state = cursor.load() if initial is None else None
        super().__init__(*(manifest(state) if state else initial))
        self._data = Prefix(root, state is not None)
        try:
            if state is None:
                self._data.sync()
                sync_directory(root)
                self._save()
            else:
                self._restore(state)
        except BaseException:
            self.close()
            raise

    def close(self):
        self._data.file.close()

    def _save(self):
        self.cursor.store(self.manifest, prefix=len(self._data), prefix_sha256=self._data.hash.hexdigest(),
                          pending=[[pos, body.hex()] for pos, body in sorted(self.pending.items())])

    def _check(self, pos, body):
        identity, total, checksum = self.manifest
        need(0 <= pos < total and pos % CHUNK == 0 and len(body) == min(CHUNK, total-pos), "stored offset")
        self.cursor.delivered(HEADER.pack(b"IXT1", 2, 0, len(body), identity, pos, total, checksum)+body)

    def _restore(self, state):
        total, checksum = self.manifest[1:]
        prefix = state["prefix"]
        storage = self._data
        info = os.fstat(storage.file.fileno())
        need(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
             and stat.S_IMODE(info.st_mode) == 0o600, "private stage")
        need(0 <= prefix <= total and (prefix == total or prefix % CHUNK == 0) and
             prefix <= info.st_size <= min(total, prefix+WINDOW*CHUNK), "stage size")
        if prefix < total:
            need(not os.path.lexists(storage.target) and info.st_nlink == 1, "unexpected link")
        for pos in range(0, prefix, PAGE):
            page = storage[pos:min(pos+PAGE, prefix)]
            need(len(page) == min(PAGE, prefix-pos), "short stage")
            storage.hash.update(page)
            for i in range(0, len(page), CHUNK):
                self._check(pos+i, page[i:i+CHUNK])
        need(storage.hash.hexdigest() == state["prefix_sha256"], "stage integrity")
        for pos, raw in state["pending"]:
            need(prefix < pos < prefix+WINDOW*CHUNK and pos not in self.pending, "stored gap")
            self.pending[pos] = bytes.fromhex(raw)
            self._check(pos, self.pending[pos])
        storage.length = prefix
        if info.st_size != prefix:
            # Crash after file write but before cursor commit. None of the
            # extra bytes is acknowledged by this state. Replay from the gap.
            os.ftruncate(storage.file.fileno(), prefix)
            storage.sync()
        if prefix == total:
            need(storage.hash.digest() == checksum, "output digest")
            storage.publish(self.cursor.hook)
            self.complete = True

    def _finish(self, checksum):
        self._data.sync()
        actual, _ = file_hash(self._data.file, len(self._data))
        need(actual == checksum == self._data.hash.digest(), "output digest")

    def accept(self, raw):
        need(not self.failed, "failed transfer")
        try:
            self.cursor.hook("after-delivery")
            self.cursor.delivered(raw)
            before = len(self._data), len(self.pending)
            ack = super().accept(raw)
            if before != (len(self._data), len(self.pending)):
                if not self.complete and len(self._data) != before[0]:
                    self._data.sync()
                self.cursor.hook("after-sync")
                self._save()
                self.cursor.hook("after-commit")
                if self.complete:
                    self._data.publish(self.cursor.hook)
            return ack
        except BaseException:
            self.failed = True
            raise

    def result(self):
        need(self.complete and not self.failed, "incomplete")
        return self._data.target


class DurableSender(FileSender):
    def __init__(self, cursor, file, identity=None):
        self.cursor = cursor
        state = cursor.load() if identity is None else None
        super().__init__(manifest(state)[0] if state else identity, file)
        if state is None:
            self._save()
            return
        need(manifest(state) == self.manifest, "source changed")
        self.base, self.window, self.credit, self.last = (state[k] for k in ("base", "window", "credit", "last"))
        self.flight = {p: (n, due) for p, n, due in state["flight"]}
        self.acked = set(state["acked"])
        self.paused = state["paused"]
        need(0 <= self.base <= len(self.data) and 1 <= self.window <= WINDOW
             and 0 <= self.credit < self.window and len(self.flight)+len(self.acked) <= WINDOW,
             "sender state")
        for pos in range(0, self.base, CHUNK):
            self.cursor.acknowledged(self._chunk(pos), ACK.pack(self.manifest[0], pos))
        for pos in self.acked:
            self.cursor.acknowledged(self._chunk(pos), ACK.pack(self.manifest[0], pos))

    def _save(self):
        self.cursor.store(self.manifest, base=self.base, window=self.window, credit=self.credit,
                          last=self.last, paused=self.paused, acked=sorted(self.acked),
                          flight=[[p,n,due] for p,(n,due) in sorted(self.flight.items())])

    def poll(self, milliseconds):
        try:
            batch = super().poll(milliseconds)
            if batch:
                self._save()  # Reserve attempts before any outbound DATA.
                self.cursor.hook("after-reserve")
            return batch
        except BaseException:
            self.failed = True
            raise

    def receipt(self, message, result):
        try:
            self.cursor.hook("after-receipt")
            super().receipt(message, result)
            _, pos = ACK.unpack(result)
            self.cursor.acknowledged(self._chunk(pos), result)
            self._save()
            self.cursor.hook("sender-commit")
        except BaseException:
            self.failed = True
            raise
