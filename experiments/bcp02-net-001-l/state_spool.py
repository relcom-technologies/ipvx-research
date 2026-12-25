"""Carry one role's signed state to node processes that start in the middle of a run.

The pinned publisher feeds three pipes with one reader each, and those readers
sit beside the coordinator. Every case starts new node processes, and N09 also
restarts B. TapPort copies each record, unopened, into one append-only file per
role. SpoolPort lets a new process check that file from the first record.

The copy adds no authority. A process verifies the publisher's signatures, the
unbroken sequence and the shared publication marker itself. A missing record is
an unavailable state, never an older one.
"""
import os
import stat
import time

from bcp.state import StateView
from bcp.wire import Reader, Reject, require
from state_pipe import ATTESTED, BODY, ERRORS, LIFETIME_NS, SIZE, PipePort, snapshot

GAP_SECONDS, PAUSE_SECONDS = 3, 0.005


class TapPort(PipePort):
    """A PipePort that copies what it read before judging it."""

    def __init__(self, *args, spool, **options):
        super().__init__(*args, **options)
        self.spool = spool

    def _accept(self, record, utc, tick):
        require(os.write(self.spool, record) == len(record), "STATE_UNAVAILABLE")
        super()._accept(record, utc, tick)


class SpoolPort(PipePort):
    """The same receiver over the copied records instead of a pipe."""

    def __init__(self, spool, public, binding, selection, *, publication, not_after, pause=time.sleep, **clocks):
        info = os.fstat(spool)
        require(stat.S_ISREG(info.st_mode), "STATE_UNAVAILABLE")
        unused, end = os.pipe()  # the pinned constructor insists on a pipe
        os.close(end)
        super().__init__(unused, public, binding, selection, publication=publication, not_after=not_after, **clocks)
        self.spool, self.pause = spool, pause

    def _replay(self, record, utc, tick):
        """An older record: everything except its own freshness, which only the newest one needs."""
        raw, sig = record[:-64], record[-64:]
        self._key.verify(sig, self.context + raw)
        r = Reader(raw)
        sequence, probe, issued, status = r.number(8), r.number(8), r.number(8), r.number(1)
        require(sequence == self._sequence + 1, "STATE_CONFLICT")
        if status:
            raise Reject(ERRORS[status] if status < len(ERRORS) else "STATE_UNAVAILABLE")
        require(self._tick <= probe <= tick and issued <= utc + 6, "TIME_UNTRUSTED")
        new = snapshot(r.take(BODY), self.binding.profile, self.selection)
        cp = new.checkpoint
        StateView(new, new, ATTESTED).check(self.binding.profile, cp, issued)
        if self._latest is not None:
            last = self._latest.checkpoint
            require(new == self._latest or (cp.number > last.number and cp.timestamp > last.timestamp
                                            and cp.block_hash != last.block_hash), "STATE_CONFLICT")
        self._sequence, self._tick, self._latest = sequence, probe, new
        self._history[cp] = new
        if len(self._history) > 8:
            del self._history[next(iter(self._history))]

    def _read_publication(self, committed, utc, tick):
        if committed is None:
            return False
        while self._sequence < committed:
            record = os.pread(self.spool, SIZE, self._sequence * SIZE)
            if len(record) != SIZE:
                return False  # published, but not copied yet
            if self._sequence + 1 < committed:
                self._replay(record, utc, tick)
                continue
            probe, failed = int.from_bytes(record[8:16], "big"), record[24]
            if not failed and tick - probe > LIFETIME_NS:
                return False  # the lease ran out unread; wait for the next one
            self._accept(record, utc, tick)
        return self._committed() == committed

    def read(self, selection, **request):
        """Wait briefly while the publisher holds the marker back. A recorded failure is final at once."""
        for _ in range(int(GAP_SECONDS / PAUSE_SECONDS)):
            try:
                return super().read(selection, **request)
            except Reject as err:
                if err.code != "STATE_UNAVAILABLE" or self._failure is not None:
                    raise
            self.pause(PAUSE_SECONDS)
        return super().read(selection, **request)
