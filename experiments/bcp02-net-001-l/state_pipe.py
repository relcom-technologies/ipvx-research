"""One-way local state delivery for the offline NET-001-L experiment.

A fresh reader key is pinned out of band for ONE run. The trusted reader
retains a single continuous SnapshotPort. No receiver can request a lookup.
Process isolation, the public key pin and the host clock are prerequisites.
"""
from contextlib import contextmanager, ExitStack
from dataclasses import replace
import fcntl
from hashlib import sha256
import os
import select
import stat
import tempfile
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from adapters.bcp02.binding import Limits
from adapters.bcp02.reader import Bundle
from freshness import ClockFence, SECOND
from bcp.state import Attestation, Connection, Edge, Node, Snapshot, StateView
from bcp.wire import Checkpoint, Reader, Reject, fixed, require, uint
from lightclient.bcp02.light import NO_CL_ROOT
from reader import PROBE_SECONDS
from snapshots import SnapshotPort, uses_run6


ERRORS = (None, "STATE_UNAVAILABLE", "STATE_CONFLICT", "STATE_STALE",
          "TIME_UNTRUSTED", "FINALITY_REQUIRED")
ATTESTED = Attestation(True, True, True, True, True, "finalized", False, False, True, True)
BODY = 80 + 3*94 + 4*99 + 2*97
SIZE = 8 + 8 + 8 + 1 + BODY + 64
LIFETIME_NS = (PROBE_SECONDS + 1) * SECOND
PUBLICATION_SIZE = 32 + 8
FANOUT = b"IPvX NET-001-L three receivers v1\0"


@contextmanager
def publication_fds():
    """Pass the writer and each read-only descriptor to their respective processes."""
    with ExitStack() as stack:
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "publication")
            writer = stack.enter_context(open(path, "xb", buffering=0))
            readers = [stack.enter_context(open(path, "rb", buffering=0)) for _ in range(3)]
            os.unlink(path)
        yield writer.fileno(), tuple(reader.fileno() for reader in readers)


def check_publication_fd(fd, access):
    info = os.fstat(fd)
    mode = fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 0 and mode == access, "STATE_UNAVAILABLE")


def context(binding, selection, *, not_after=None):
    ids, edges, rules = selection.nfts, selection.edges, selection.connections
    require((len(ids), len(edges), len(rules)) == (3, 4, 2)
            and not set(edges).intersection(rules), "STATE_UNAVAILABLE")
    base = sha256(b"IPvX NET-001-L local state v1\0" + binding.fingerprint +
                  b"".join(uint(n, 32) for n in ids) + b"".join(edges + rules)).digest()
    if not_after is None:
        require(not uses_run6(binding), "STATE_UNAVAILABLE")
        return base
    require(type(not_after) is int and 0 < not_after < 2**64, "STATE_UNAVAILABLE")
    return sha256(b"IPvX NET-001-L permit expiry v1\0" + base + uint(not_after, 8)).digest()


def body(snapshot, scope):
    require(set(snapshot.nodes) == set(scope.nfts) and set(snapshot.edges) == set(scope.edges)
            and set(snapshot.connections) == set(scope.connections), "STATE_UNAVAILABLE")
    out = bytearray(snapshot.checkpoint.encode())
    for nft in scope.nfts:
        n = snapshot.nodes[nft]
        require(n.nft == nft, "STATE_CONFLICT")
        out += fixed(n.owner, 20) + uint(n.epoch, 8) + fixed(n.signing_key, 32) + fixed(n.encryption_key, 32)
        out += uint(n.status, 1) + uint(n.roles, 1)
    for rule in scope.edges + scope.connections:
        edge = rule in scope.edges
        r = (snapshot.edges if edge else snapshot.connections)[rule]
        require(r.rule == rule and r.source in scope.nfts and r.destination in scope.nfts
                and r.source != r.destination, "STATE_CONFLICT")
        out += uint(r.source, 32) + uint(r.destination, 32)
        out += uint(r.version, 8) + uint(r.source_epoch, 8) + uint(r.destination_epoch, 8)
        if edge:
            out += uint(r.cost, 4) + uint(r.max_ciphertext, 2) + uint(r.traffic_mask, 4) + uint(r.status, 1)
        else:
            require(r.allowed_edges.issubset(scope.edges), "STATE_CONFLICT")
            out += uint(r.traffic_mask, 4) + uint(r.max_hops, 1) + uint(r.max_ciphertext, 2) + uint(r.status, 1)
            out += uint(sum(1 << i for i, e in enumerate(scope.edges) if e in r.allowed_edges), 1)
    return bytes(out)


def snapshot(data, profile, scope):
    reader = Reader(data)
    number, take = reader.number, reader.take
    cp = Checkpoint.read(reader)
    nodes = {n: Node(n, take(20), number(8), take(32), take(32), number(1), number(1)) for n in scope.nfts}
    edges, connections = {}, {}
    for rule in scope.edges + scope.connections:
        args = rule, number(32), number(32), number(8), number(8), number(8)
        if rule in scope.edges:
            edges[rule] = Edge(*args, number(4), number(2), number(4), number(1))
        else:
            mask, hops, size, status, bits = number(4), number(1), number(2), number(1), number(1)
            allowed = frozenset(e for i, e in enumerate(scope.edges) if bits & (1 << i))
            connections[rule] = Connection(*args, mask, hops, size, status, allowed)
    reader.done()
    result = Snapshot(profile, cp, nodes, edges, connections)
    require(body(result, scope) == data, "STATE_CONFLICT")
    return result


class Publisher:
    """The reader owns the only write ends and a distinct temporary signing key."""

    def __init__(self, port, outputs, *, publication=None):
        require(type(port) is SnapshotPort, "STATE_UNAVAILABLE")
        self.port = port
        self.scope = port._reader.selection
        self._run = port.registry_run
        self.context = context(port.binding, self.scope,
                               not_after=self._run.not_after if self._run is not None else None)
        if self._run is not None:
            require(publication is not None, "STATE_UNAVAILABLE")
            self._run.attach(port.binding, self.scope)
        self.outputs = tuple(outputs)
        self.publication = publication
        if publication is None:
            require(len(self.outputs) == 1, "STATE_UNAVAILABLE")
        else:
            require(len(self.outputs) == len(set(self.outputs)) == 3, "STATE_UNAVAILABLE")
            check_publication_fd(publication, os.O_WRONLY)
            require(os.fstat(publication).st_size == 0, "STATE_UNAVAILABLE")
            self.context = FANOUT + self.context
        for fd in self.outputs:
            require(stat.S_ISFIFO(os.fstat(fd).st_mode), "STATE_UNAVAILABLE")
            os.set_blocking(fd, False)
        self._key = Ed25519PrivateKey.generate()
        self.public = self._key.public_key().public_bytes_raw()
        self._sequence = 0

    @property
    def publication_number(self):
        """For the local recorder, after poll has completed successfully."""
        return self._sequence

    def poll(self, *, clock_trusted, barrier=False):
        require(self._key is not None, "STATE_UNAVAILABLE")
        key, self._key = self._key, None
        self.port._published_ns = None
        if self.publication is not None:
            try:
                # Invalidate the previous lease before any new read or write.
                os.ftruncate(self.publication, 0)
            except OSError as err:
                raise Reject("STATE_UNAVAILABLE") from err
        reader = self.port._reader
        try:
            self.port.poll(clock_trusted=clock_trusted, barrier=barrier)
            if self.port._tip is None:
                self._key = key
                return None
            _, utc = reader._time(clock_trusted)
            view = self.port._read(self.scope, now=utc, clock_trusted=clock_trusted).view
            require(view.packet == view.latest and view.attestation == ATTESTED, "STATE_CONFLICT")
            if self._run is not None:
                index = self._run.check(view.latest, now=utc)
                require(index is not None, "STATE_UNAVAILABLE")
            data = body(view.latest, self.scope)
            # Never renew a lease by calling poll() before the next probe is due.
            tick = self.port._polled_ns
            status = 0
        except Reject as err:
            status = ERRORS.index(err.code) if err.code in ERRORS else 1
            utc, tick, data = 0, 0, bytes(BODY)
        self._sequence += 1
        raw = uint(self._sequence, 8) + uint(tick, 8) + uint(utc, 8) + uint(status, 1) + data
        record = raw + key.sign(self.context + raw)
        require(len(record) == SIZE, "STATE_UNAVAILABLE")

        def check_time():
            # Reuse the original readiness tick and the header's clock fence.
            # Signing, pipe writes and the marker can consume the whole lease.
            now, current_utc = reader._time(clock_trusted)
            if self._run is not None:
                self._run.check_time(current_utc, reader._fence)
            reader._fence.until_ns(view)
            require(now - tick <= LIFETIME_NS, "STATE_UNAVAILABLE")
            return current_utc

        # A stopped receiver or a full pipe ends the run even if an earlier
        # receiver already got this record. The sole writer must release all
        # outputs on exit. Never retry part of a fan-out with this key.
        try:
            for fd in self.outputs:
                require(os.write(fd, record) == SIZE, "STATE_UNAVAILABLE")
            if not status:
                check_time()
            if self.publication is not None:
                marker = self.public + uint(self._sequence, 8)
                try:
                    require(os.pwrite(self.publication, marker, 0) == PUBLICATION_SIZE, "STATE_UNAVAILABLE")
                    if not status:
                        released = check_time()
                except (Reject, OSError):
                    # Suppress a late or incomplete marker. Never reissue this
                    # sequence. Each receiver still checks time at use.
                    os.ftruncate(self.publication, 0)
                    raise
        except OSError as err:
            raise Reject("STATE_UNAVAILABLE") from err
        if status:
            raise Reject(ERRORS[status])
        if self._run is not None:
            self._run._published(index, view.latest.checkpoint, released)
            self.port._published_ns = tick
        self._key = key
        return view.latest.checkpoint


class PipePort:
    """Single-consumer AdapterCore port. Drain queued changes before every use."""

    def __init__(self, fd, public, binding, selection, *, publication=None, not_after=None,
                 wall=time.time, monotonic=time.monotonic):
        require(stat.S_ISFIFO(os.fstat(fd).st_mode), "STATE_UNAVAILABLE")
        os.set_blocking(fd, False)
        self.fd = fd
        self._key = Ed25519PublicKey.from_public_bytes(public)
        self.binding, self.selection, self.limits = binding, selection, Limits()
        self.not_after = not_after
        self.context = context(binding, selection, not_after=not_after)
        self.publication = publication
        if publication is not None:
            check_publication_fd(publication, os.O_RDONLY)
            self.context = FANOUT + self.context
            self._public = public
            self._poll = select.poll()
            self._poll.register(fd, select.POLLIN)
        self.wall, self.monotonic = wall, monotonic
        self._history = {}
        self._fence = ClockFence()
        self._latest = self._failure = None
        self._sequence = self._tick = 0

    @property
    def publication_number(self):
        """Last authenticated sequence, meaningful only after a successful read."""
        return self._sequence

    def has_seen(self, checkpoint):
        """Conservative local evidence only. A new sequence can repeat a checkpoint."""
        return checkpoint in self._history

    def follows(self, publisher):
        """Compare public bindings and the local marker, without reading state."""
        return (self.publication is not None and publisher.publication is not None
                and self._public == publisher.public and self.context == publisher.context
                and os.path.sameopenfile(self.publication, publisher.publication))

    def _accept(self, record, utc, tick):
        require(len(record) == SIZE, "STATE_UNAVAILABLE")
        raw, sig = record[:-64], record[-64:]
        self._key.verify(sig, self.context + raw)
        r = Reader(raw)
        sequence, probe, issued, status = r.number(8), r.number(8), r.number(8), r.number(1)
        require(sequence == self._sequence + 1, "STATE_CONFLICT")
        if status:
            require(status < len(ERRORS) and not any(raw[25:]) and not probe and not issued,
                    "STATE_UNAVAILABLE")
            raise Reject(ERRORS[status])
        require(self._tick <= probe <= tick and abs(utc - issued) <= 6, "TIME_UNTRUSTED")
        require(tick - probe <= LIFETIME_NS, "STATE_UNAVAILABLE")
        new = snapshot(r.take(BODY), self.binding.profile, self.selection)
        cp = new.checkpoint
        view = StateView(new, new, ATTESTED)
        view.check(self.binding.profile, cp, utc)
        self._fence.until_ns(view)
        if self._latest is not None:
            last = self._latest.checkpoint
            require(new == self._latest or (cp.number > last.number and cp.timestamp > last.timestamp
                                            and cp.block_hash != last.block_hash), "STATE_CONFLICT")
        self._sequence, self._tick, self._latest = sequence, probe, new
        self._history[cp] = new
        if len(self._history) > 8:
            del self._history[next(iter(self._history))]

    def _drain(self, utc, tick):
        # A burst beyond the retained checkpoint count is an overrun.
        for i in range(9):
            try:
                record = os.read(self.fd, SIZE)
            except BlockingIOError:
                return
            require(i < 8, "STATE_UNAVAILABLE")
            self._accept(record, utc, tick)

    def _committed(self):
        marker = os.pread(self.publication, PUBLICATION_SIZE + 1, 0)
        if not marker:
            return None
        require(len(marker) == PUBLICATION_SIZE and marker[:32] == self._public, "STATE_UNAVAILABLE")
        number = int.from_bytes(marker[32:], "big")
        require(number > 0 and number >= self._sequence, "STATE_CONFLICT")
        return number

    def _read_publication(self, committed, utc, tick):
        if committed is None:
            return False
        # A concurrent publication may enqueue more bytes. Only consume the
        # already published prefix. Never wait for a later write or marker.
        require(committed - self._sequence <= 8, "STATE_UNAVAILABLE")
        while self._sequence < committed:
            self._accept(os.read(self.fd, SIZE), utc, tick)
        pending_or_closed = self._poll.poll(0)
        if self._committed() != committed:
            return False
        require(not pending_or_closed, "STATE_UNAVAILABLE")
        return True

    def _clock(self, now, clock_trusted):
        try:
            tick, utc = self._fence.sample(self.monotonic(), self.wall(), clock_trusted=clock_trusted)
            require(type(now) is int and abs(now-utc) <= 5, "TIME_UNTRUSTED")
            if self.not_after is not None:
                self._fence.before(self.not_after)
                require(now < self.not_after, "TIME_UNTRUSTED")
            return tick, utc
        except Reject as err:
            self._failure = err.code
            raise

    def read(self, selection, *, now, clock_trusted, packet_checkpoint=None, confirmed_core_checkpoint=None):
        require(selection == self.selection, "STATE_UNAVAILABLE")
        ready = False
        try:
            if self._failure is None:
                committed = self._committed() if self.publication is not None else None
                tick, utc = self._clock(now, clock_trusted)
                if self.publication is None:
                    self._drain(utc, tick)
                    ready = True
                else:
                    ready = self._read_publication(committed, utc, tick)
        except (InvalidSignature, OSError):
            self._failure = "STATE_UNAVAILABLE"
        except Reject as err:
            self._failure = err.code
        if self._failure and self._failure != "STATE_UNAVAILABLE":
            raise Reject(self._failure)
        # Decoding or a failed read may outlast the remaining age budget.
        tick, utc = self._clock(now, clock_trusted)
        latest = self._latest
        require(latest is not None, "STATE_UNAVAILABLE")
        self._fence.until_ns(StateView(latest, latest, ATTESTED))
        require(ready and not self._failure and tick - self._tick <= LIFETIME_NS, "STATE_UNAVAILABLE")
        cp = latest.checkpoint if packet_checkpoint is None else packet_checkpoint
        require(type(cp) is Checkpoint and cp in self._history, "FINALITY_REQUIRED")
        saved = confirmed_core_checkpoint
        require(saved is None or type(saved) is Checkpoint and saved in self._history, "STATE_UNAVAILABLE")
        flags = replace(ATTESTED, latest_extends_saved=True) if saved is not None else ATTESTED
        view = StateView(self._history[cp], latest, flags)
        view.check(self.binding.profile, cp, utc)
        view.check(self.binding.profile, cp, now)
        self._fence.until_ns(view)
        return Bundle(view, NO_CL_ROOT, 0, 0, selection)
