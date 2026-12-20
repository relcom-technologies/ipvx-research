"""Private STACK-003 actor. All trust and messages here are offline fixtures."""
from contextlib import closing
import fcntl
import json
import os
from pathlib import Path
import secrets
import sqlite3
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"stack-001")]
from disk_actor import DiskPeer, storage_failure
from peer import (Ed25519PrivateKey, X25519PrivateKey, Port, Pins, PROFILE, START,
                  LABELS, NameFailure, Reject, deny_sockets, digest, require)
from bootstrap import validate
from bcp.wire import Checkpoint
from durable import Cursor, DurableReceiver, DurableSender, sync_directory
from file_exercise import generate

CRASH = 47
RX = ("after-delivery", "after-sync", "during-commit", "after-commit", "before-link", "after-link")
TX = ("after-receipt", "sender-commit", "after-reserve")
PHASES = RX+TX


class Actor(DiskPeer):
    def __init__(self, number, directory, source, material, *, reopen):
        super().__init__(number, directory)
        self.source = source
        self.reopen = reopen
        self.fault = None
        self.key = Ed25519PrivateKey.from_private_bytes(material[:32])
        self.decrypt = X25519PrivateKey.from_private_bytes(material[32:64])
        self.secret = material[64:]
        self.lock = self.files.enter_context((self.root/"writer").open("rb" if reopen else "xb"))
        fcntl.flock(self.lock, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def cut(self, phase):
        if phase == self.fault:
            os._exit(CRASH)

    def cursor(self):
        require(self.n in LABELS and {self.n, self.target} == set(LABELS), "STATE_CONFLICT")
        dest, = set(LABELS)-{self.source}
        state = self.core.state.latest
        binding = digest(self.port.pins.fingerprint()+state.checkpoint.encode())
        return Cursor(self.core.journal, self.secret, binding, self.source, dest,
                      "tx" if self.n == self.source else "rx", self.cut)

    def install(self, bundle, keys=None, compact=False, name=None):
        require(not compact, "UNSUPPORTED_VERSION")
        if not self.reopen or self.port is not None:
            return super().install(bundle, keys, compact, name)
        require(self.n in LABELS and name is not None, "STATE_CONFLICT")
        pins = Pins(PROFILE, 0, START, tuple(bytes.fromhex(k) for k in keys))
        self.port = Port(self.path, pins)
        self.compact, self.name = False, name
        current = self.port.current(now=self.clock()["now"], trusted=True)
        candidate = validate(pins, bytes.fromhex(bundle["record"]))
        # Re-evaluate the signed checkpoint and name. An intervening update
        # requires separate authorization under the new state, never fallback.
        self.port.receive(bytes.fromhex(bundle["record"]), now=self.clock()["now"], trusted=True)
        require(candidate == current, "STATE_CONFLICT")
        # Allow SQLite to roll back a hot journal. Never create a missing DB.
        with closing(sqlite3.connect(self.db_path.as_uri()+"?mode=rw", uri=True)) as db:
            require(db.execute("PRAGMA integrity_check").fetchall() == [("ok",)], "STATE_CONFLICT")
            require(db.execute("SELECT value FROM meta WHERE key='checkpoint'").fetchone() ==
                    (Checkpoint(current.height, current.identity, current.state, current.timestamp).encode(),), "STATE_CONFLICT")
        record = super().install(bundle)
        if self.n == self.source:
            self.sender = DurableSender(self.cursor(), self.files.enter_context((self.root/"input").open("rb")))
            record.update(prefix=self.sender.base, outstanding=len(self.sender.flight))
        else:
            self.receiver = DurableReceiver(self.cursor(), self.root)
            self.files.callback(self.receiver.close)
            record.update(prefix=len(self.receiver._data), pending=len(self.receiver.pending))
        require(not self.core._sessions and not self.core._routes and not self.links, "STATE_CONFLICT")
        record.update(empty_sessions=True)
        return record

    def new_sender(self, size):
        source = self.root/"input"
        expected = generate(source, size)
        stream = self.files.enter_context(source.open("rb"))
        os.fsync(stream.fileno())
        sync_directory(self.root)
        obj = DurableSender(self.cursor(), stream, secrets.token_bytes(16))
        require(expected == obj.manifest[2], "INVALID_PAYLOAD")
        return obj

    def new_receiver(self, identity, total, checksum):
        require(self.n != self.source, "POLICY_DENIED")
        obj = DurableReceiver(self.cursor(), self.root, (identity, total, checksum))
        self.files.callback(obj.close)
        return obj

    def run(self, op, ms, **kwargs):
        if op == "arm":
            require(self.fault is None and self.core is not None and not self.finished, "STATE_UNAVAILABLE")
            phase = kwargs["phase"]
            require(phase in (TX if self.n == self.source else RX), "POLICY_DENIED")
            self.fault = phase
            return phase
        return super().run(op, ms, **kwargs)


def main():
    sys.addaudithook(deny_sockets)
    n, directory, src, fd, mode = sys.argv[1:]
    with os.fdopen(int(fd), "rb") as reader:
        # Only the local disposable test supervisor holds these restart pins.
        material = reader.read(97)
    require(len(material) == 96 and mode in ("create", "reopen"), "STATE_UNAVAILABLE")
    actor = Actor(int(n), Path(directory), int(src), material, reopen=mode == "reopen")
    try:
        for line in sys.stdin.buffer:
            request = json.loads(line)
            try:
                reply = dict(result=actor.run(**request))
            except (Reject, NameFailure) as exc:
                if request["op"] == "install":
                    raise
                reply = dict(reject=exc.code)
            print(json.dumps(reply, separators=(",", ":")), flush=True)
    finally:
        actor.close()


if __name__ == "__main__":
    try:
        main()
    except (sqlite3.Error, OSError) as exc:
        raise SystemExit(storage_failure(exc)) from None
