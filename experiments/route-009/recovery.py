"""Private ROUTE-009 receipt observations for one serialized journal writer."""
from contextlib import contextmanager
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from bcp.journal import Journal
from bcp.wire import uint


class ReportingJournal(Journal):
    """Use for every write after adoption. No timer or transport on restore.

    Journal.receipt inserts a row only for an advance to ACCEPTED or
    COMPLETED (or the initial error, excluded here). An older or equal
    phase has no insert. A connection-local trigger participates in that
    existing transaction. Retain the timing even after acknowledgement.
    """

    def __init__(self, path):
        super().__init__(path)
        self.samples = {}
        self.db.create_function("arrival_class", 2, self._timing)
        self.db.create_function("after_observation", 0, self.after_observation)
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS observations (
                source BLOB NOT NULL, message BLOB NOT NULL, phase INTEGER NOT NULL,
                timing TEXT NOT NULL, pending INTEGER NOT NULL,
                PRIMARY KEY (source, message, phase));
            -- Prior receipts establish a phase only. Import them for polling
            -- without creating a new notification or inferring the first time.
            INSERT OR IGNORE INTO observations
                SELECT source, message, phase, '?', 0 FROM receipts WHERE phase IN (1,2);
            CREATE TEMP TRIGGER observe AFTER INSERT ON main.receipts
            WHEN NEW.phase IN (1,2)
            BEGIN
                INSERT INTO observations VALUES
                    (NEW.source, NEW.message, NEW.phase,
                     arrival_class(NEW.source, NEW.message), 1);
                SELECT after_observation();
            END;
        """)

    def after_observation(self):
        """Test seam inside the transaction, before Journal.receipt commits."""

    def _timing(self, source, message):
        return self.samples.get((source, message), "?")

    @contextmanager
    def receiving(self, source, now, reports):
        """Scope same-clock deadlines to one call through the regular Core."""
        self.samples = {(uint(source, 32), msg): "ok" if now <= r.deadline else "late"
                        for msg, r in reports.items()}
        try:
            yield
        finally:
            self.samples = {}

    def restored(self, source, message):
        """After a stop, a request alone establishes neither success nor failure."""
        key = uint(source, 32), message
        row = self.db.execute("""
            SELECT r.phase, a.timing, c.timing FROM requests q
            LEFT JOIN receipts r USING (source, message)
            LEFT JOIN observations a ON a.source=q.source AND a.message=q.message AND a.phase=1
            LEFT JOIN observations c ON c.source=q.source AND c.message=q.message AND c.phase=2
            WHERE q.source=? AND q.message=?""", key).fetchone()
        if row is None:
            return "EMPTY", "-", "-"
        phase, accepted, completed = row
        if phase == 2:
            return "COMPLETED", accepted or completed, completed
        if phase == 1:
            return "ACCEPTED", accepted, "-"
        return "UNKNOWN", "-", "-"

    def pending(self):
        """Return stable (source, message, phase) keys in observation order."""
        rows = self.db.execute("""
            SELECT source, message, phase FROM observations WHERE pending=1 ORDER BY rowid""")
        return [(int.from_bytes(src, "big"), msg, phase) for src, msg, phase in rows]

    def acknowledge(self, source, message, phase):
        self.db.execute("""
            UPDATE observations SET pending=0 WHERE source=? AND message=? AND phase=?""",
                        (uint(source, 32), message, phase))
