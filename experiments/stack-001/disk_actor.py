"""Local disk-backed STACK-001 actor. No session or identity recovery."""
from contextlib import ExitStack, closing
import errno
from hashlib import file_digest
from pathlib import Path
import secrets
import sqlite3
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from peer import Journal, Peer, deny_sockets, main
from bcp.wire import require
from file_exercise import generate
from file_transfer import FileReceiver, FileSender


def storage_failure(exc):
    # A failed rollback may obscure an earlier SQLITE_FULL. Only return
    # a local diagnosis. Never put host paths or DB errors on the wire.
    for cause in (exc, exc.__context__):
        if (getattr(cause, "sqlite_errorcode", None) == sqlite3.SQLITE_FULL or
                getattr(cause, "errno", None) in (errno.ENOSPC, errno.EDQUOT)):
            return "disk actor stopped: storage capacity exhausted"
    return "disk actor stopped: local I/O error"


class DiskPeer(Peer):
    def __init__(self, number, directory):
        super().__init__(number, directory)
        self.root = Path(directory)
        self.files = ExitStack()
        self.db_path = self.root/"messages.db"
        self.finished = False

    def close(self):
        try:
            self.files.close()
        finally:
            super().close()

    def open_journal(self):
        journal = Journal(self.db_path)
        require(journal.db.execute("PRAGMA synchronous").fetchone() == (2,), "STATE_UNAVAILABLE")
        return journal

    def new_sender(self, size):
        source = self.root/"input"
        expected = generate(source, size)
        sender = FileSender(secrets.token_bytes(16), self.files.enter_context(source.open("rb")))
        require(expected == sender.manifest[2], "INVALID_PAYLOAD")
        return sender

    def new_receiver(self, identity, total, checksum):
        return self.files.enter_context(FileReceiver(identity, total, checksum, target=self.root/"output"))

    def result(self):
        path = self.receiver.result()
        with path.open("rb") as stream:
            return dict(size=path.stat().st_size, digest=file_digest(stream, "sha256").hexdigest())

    def run(self, op, ms, **kwargs):
        require(not self.finished, "STATE_UNAVAILABLE")
        if op != "inspect":
            return super().run(op, ms, **kwargs)
        require(ms == self.ms and not kwargs, "TIME_UNTRUSTED")
        self.finished = True
        self.files.close()
        self.core.journal.close()
        # Last command. No new traffic is possible on this actor.
        with closing(sqlite3.connect(self.db_path.as_uri()+"?mode=ro", uri=True)) as db:
            require(db.execute("PRAGMA integrity_check").fetchall() == [("ok",)], "STATE_CONFLICT")
            counts = {table: db.execute("SELECT COUNT(*) FROM "+table).fetchone()[0]
                      for table in ("requests", "deliveries", "receipts")}
            complete = db.execute("""SELECT count(*) FROM requests q JOIN receipts r
                ON q.source=r.source AND q.message=r.message WHERE r.phase=2""").fetchone()[0]
            checkpoint = db.execute("SELECT value FROM meta WHERE key='checkpoint'").fetchone()[0]
            require(checkpoint == self.core.state.latest.checkpoint.encode(), "STATE_CONFLICT")
            return dict(counts, completed=complete, sqlite_bytes=self.db_path.stat().st_size,
                        page_size=db.execute("PRAGMA page_size").fetchone()[0])


if __name__ == "__main__":
    sys.addaudithook(deny_sockets)
    try:
        main(DiskPeer)
    except (sqlite3.Error, OSError) as exc:
        raise SystemExit(storage_failure(exc)) from None
