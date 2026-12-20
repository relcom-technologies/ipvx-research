"""Single-owner, read-only snapshot interface for a NET-001-L node.

Only the trusted scheduler can advance this port. Packet handlers cannot trigger
network I/O or choose a new scope. This is the in-process boundary, not the
namespace transport or authorization to deploy it.
"""
from dataclasses import replace
from hashlib import sha256
import json
import sqlite3
import time

from adapters.bcp02.codec import hexdata
from adapters.bcp02.reader import Bundle
from freshness import SECOND
from bcp.state import StateView
from bcp.wire import Checkpoint, Reject, require
from lightclient.bcp02.light import LightAdapter, NO_CL_ROOT
from reader import PROBE_SECONDS, REG, REG_DIGEST, WindowReader


def uses_run6(binding):
    """The historical contracts must not silently take the test-only path."""
    raw = (REG / "protocol.json").read_bytes()
    require(sha256(raw).hexdigest() == REG_DIGEST, "STATE_UNAVAILABLE")
    addresses = json.loads(raw)["contracts"]["addresses"]
    return bool(set(binding.addresses).intersection(map(hexdata, addresses)))


class SnapshotPort:
    """One reader, one store, one selection, a bounded chain of verified heads.

    Every successful LightAdapter read verifies the prior store tip as an
    ancestor of the new head. Only snapshots from this unbroken chain can
    serve as packet C. A node restart loses that cache. Re-establish saved
    journal ancestry via a required LC read before admitting new packets.
    """

    def __init__(self, adapter, selection, *, wall=time.time, monotonic=time.monotonic,
                 registry_run=None):
        require(type(adapter) is LightAdapter, "STATE_UNAVAILABLE")
        self.binding, self.limits = adapter.binding, adapter.limits
        self.registry_run = registry_run
        self._published_ns = None
        if uses_run6(self.binding) or registry_run is not None:
            # N08 uses an isolated, unpinned test registry without a review envelope.
            from registry_scope import RegistryRun
            require(type(registry_run) is RegistryRun, "STATE_UNAVAILABLE")
            require(registry_run.binding == self.binding and registry_run.selection == selection,
                    "STATE_CONFLICT")
        self._reader = WindowReader(adapter, selection, wall=wall, monotonic=monotonic)
        self._tip = self._resumed = self._failure = self._polled_ns = None
        self._history = {}

    def _anchor(self):
        try:
            point = self._reader.adapter.store.get()
            require(self._tip is None or point is not None and point.execution == self._tip,
                    "STATE_CONFLICT")
        except (Reject, sqlite3.Error) as err:
            self._failure = getattr(err, "code", "STATE_UNAVAILABLE")
            raise Reject(self._failure) from None

    def poll(self, *, clock_trusted, resume=None, barrier=False):
        """Scheduler only. N08 explicitly forces the first post-barrier read."""
        if self._failure:
            raise Reject(self._failure)
        self._anchor()
        require(resume is None or self._tip is None and type(resume) is Checkpoint, "STATE_UNAVAILABLE")
        require(not barrier or self._tip is not None, "STATE_UNAVAILABLE")
        try:
            if self.registry_run is not None:
                _, utc = self._reader._time(clock_trusted)
                self.registry_run.check_time(utc, self._reader._fence)
            view = self._reader.poll(clock_trusted=clock_trusted,
                                     confirmed_core_checkpoint=self._tip if barrier else resume)
            self._polled_ns = self._reader._last_probe_ns
            if self.registry_run is not None:
                tick, utc = self._reader._time(clock_trusted)
                self.registry_run.check_time(utc, self._reader._fence)
            if view is None:
                return None
            if resume is not None:
                require(view.attestation.latest_extends_saved is True, "STATE_CONFLICT")
                self._resumed = resume
            # A correct light-client answer may still describe a different run.
            # Reject it before installing a tip or making it available locally.
            if self.registry_run is not None:
                remaining = (PROBE_SECONDS + 1)*SECOND - (tick-self._polled_ns)
                index = self.registry_run.check(view.latest, now=utc, timeout=remaining/SECOND)
                if index is None:
                    return None
                tick, utc = self._reader._time(clock_trusted)
                require(tick-self._polled_ns <= (PROBE_SECONDS + 1)*SECOND, "STATE_UNAVAILABLE")
                self.registry_run.check_time(utc, self._reader._fence)
                self._reader._fence.until_ns(view)
            self._tip = cp = view.latest.checkpoint
            self._anchor()
            if cp in self._history:
                require(self._history[cp] == view.latest, "STATE_CONFLICT")
            self._history[cp] = view.latest
            while len(self._history) > 8:
                del self._history[next(iter(self._history))]
            return cp
        except Reject as err:
            self._failure = err.code
            raise

    def read(self, selection, *, now, clock_trusted, packet_checkpoint=None, confirmed_core_checkpoint=None):
        """AdapterCore interface. Only expose a successfully committed publication."""
        bundle = self._read(selection, now=now, clock_trusted=clock_trusted,
                            packet_checkpoint=packet_checkpoint,
                            confirmed_core_checkpoint=confirmed_core_checkpoint)
        if self.registry_run is not None:
            require(self._published_ns is not None and self._published_ns == self._polled_ns,
                    "STATE_UNAVAILABLE")
        return bundle

    def _read(self, selection, *, now, clock_trusted, packet_checkpoint=None,
              confirmed_core_checkpoint=None):
        """Publisher may inspect a candidate before committing its common marker."""
        require(selection == self._reader.selection, "STATE_UNAVAILABLE")
        if self.registry_run is not None and self._tip is None and not self._failure:
            raise Reject("STATE_UNAVAILABLE")
        # A local rejection after an LC read can leave the LC store ahead
        # of the published point. Preserve the original terminal reason.
        # LC outages still use WindowReader's transition to STATE_STALE.
        if self.registry_run is not None and self._failure and not self._reader._failure:
            raise Reject(self._failure)
        self._anchor()
        if self._failure and self._failure != "STATE_UNAVAILABLE":
            raise Reject(self._failure)
        current = self._reader.current(clock_trusted=clock_trusted)
        if self._failure:
            raise Reject(self._failure)
        tick, wall = self._reader._time(clock_trusted)
        require(type(now) is int and abs(wall-now) <= 5, "TIME_UNTRUSTED")
        if self.registry_run is not None:
            self.registry_run.check_time(max(now, wall), self._reader._fence)
        require(self._polled_ns is not None and tick-self._polled_ns <= (PROBE_SECONDS + 1)*SECOND,
                "STATE_UNAVAILABLE")
        require(current.latest.checkpoint == self._tip, "STATE_CONFLICT")
        cp = self._tip if packet_checkpoint is None else packet_checkpoint
        require(type(cp) is Checkpoint and cp in self._history, "FINALITY_REQUIRED")
        saved = confirmed_core_checkpoint
        if saved is not None:
            require(type(saved) is Checkpoint and (saved in self._history or saved == self._resumed),
                    "STATE_UNAVAILABLE")
        attestation = replace(current.attestation, latest_extends_saved=True if saved is not None else None)
        view = StateView(self._history[cp], current.latest, attestation)
        view.check(self.binding.profile, cp, wall)
        view.check(self.binding.profile, cp, now)
        self._reader._fence.until_ns(view)
        return Bundle(view, NO_CL_ROOT, 0, 0, selection)
