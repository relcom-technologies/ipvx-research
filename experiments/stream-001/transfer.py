"""Experimental application records. Input must already be BCP authenticated."""
from hashlib import sha256
from struct import Struct

HEADER = Struct(">4sBBH16sQQ32s")
ACK = Struct(">16sQ")
CHUNK, WINDOW, MAX = 128, 8, 1_000_000_000


def need(value, message):
    if not value:
        raise ValueError(message)


def digest(data):
    return sha256(data).digest()


def message_id(raw):
    return digest(b"IPvX/STREAM-001\0" + raw)


def valid_id(identity):
    return type(identity) is bytes and len(identity) == 16 and any(identity)


def datagram(identity, payload):
    need(valid_id(identity) and type(payload) is bytes and 0 < len(payload) <= 136, "invalid datagram")
    return HEADER.pack(b"IXT1", 1, 0, len(payload), identity, 0, len(payload), digest(payload)) + payload


def parse(raw):
    need(type(raw) is bytes and HEADER.size < len(raw) <= 208, "length")
    magic, kind, flags, size, identity, pos, total, checksum = HEADER.unpack_from(raw)
    body = raw[HEADER.size:]
    need(magic == b"IXT1" and kind in (1, 2) and flags == 0 and valid_id(identity)
         and size == len(body) and 0 < total <= MAX, "header")
    if kind == 1:
        need(pos == 0 and total == size and digest(body) == checksum, "datagram")
    else:
        need(pos % CHUNK == 0 and pos < total and size == min(CHUNK, total-pos), "chunk")
    return kind, identity, pos, total, checksum, body


class Receiver:
    def __init__(self, identity, total, checksum):
        need(valid_id(identity) and type(total) is int and 0 < total <= MAX
             and type(checksum) is bytes and len(checksum) == 32, "manifest")
        self.manifest = identity, total, checksum
        self._data, self.pending = bytearray(), {}
        self.failed = self.complete = False

    def accept(self, raw):
        need(not self.failed, "failed transfer")
        kind, identity, pos, total, checksum, body = parse(raw)
        need(kind == 2 and (identity, total, checksum) == self.manifest, "wrong stream")
        base = len(self._data)
        need(pos < base+WINDOW*CHUNK, "outside window")
        if pos < base or pos in self.pending:
            existing = self._data[pos:pos+len(body)] if pos < base else self.pending[pos]
            need(body == existing, "conflicting duplicate")
        else:
            self.pending[pos] = body
            while len(self._data) in self.pending:
                self._data.extend(self.pending.pop(len(self._data)))
            if len(self._data) == total:
                self._finish(checksum)
                self.complete = True
        return ACK.pack(identity, pos)

    def _finish(self, checksum):
        self.failed = digest(self._data) != checksum
        need(not self.failed, "digest mismatch")

    def result(self):
        need(self.complete and not self.failed, "incomplete")
        return bytes(self._data)


class Sender:
    def __init__(self, identity, data):
        need(valid_id(identity) and type(data) is bytes and 0 < len(data) <= MAX, "manifest")
        self.data = data
        self._start(identity, digest(data))

    def _start(self, identity, checksum):
        self.manifest = identity, len(self.data), checksum
        self.base = self.credit = self.last = 0
        self.window = 1
        self.flight, self.acked = {}, set()
        self.paused = self.failed = False

    @property
    def complete(self):
        return self.base == len(self.data)

    def _chunk(self, pos):
        identity, total, checksum = self.manifest
        body = self.data[pos:pos+CHUNK]
        return HEADER.pack(b"IXT1", 2, 0, len(body), identity, pos, total, checksum) + body

    def poll(self, milliseconds, *, before=None):
        need(not self.failed, "failed transfer")
        need(type(milliseconds) is int and milliseconds >= self.last, "clock")
        self.last = milliseconds
        if self.paused or self.complete:
            return []
        due = [p for p, (_, deadline) in self.flight.items() if milliseconds >= deadline]
        if due:
            self.window, self.credit = 1, 0
            if any(self.flight[p][0] >= 3 for p in due):
                self.failed = True
                raise TimeoutError("attempt budget")
            pos = min(due)
            attempts, _ = self.flight[pos]
            self.flight[pos] = attempts+1, milliseconds+1000*(2**attempts)
            return [self._chunk(pos)]
        batch = []
        end = min(len(self.data), self.base+WINDOW*CHUNK)
        if before is not None:
            need(type(before) is int and self.base <= before <= len(self.data)
                 and (before == len(self.data) or before % CHUNK == 0), "send boundary")
            end = min(end, before)
        for pos in range(self.base, end, CHUNK):
            if len(self.flight) >= self.window:
                break
            if pos not in self.flight and pos not in self.acked:
                self.flight[pos] = 1, milliseconds+1000
                batch.append(self._chunk(pos))
        return batch

    def receipt(self, message, result):
        """Called only for a verified COMPLETED receipt on the bound connection."""
        need(not self.failed and type(result) is bytes and len(result) == ACK.size, "receipt")
        identity, pos = ACK.unpack(result)
        need(identity == self.manifest[0] and pos < len(self.data) and pos % CHUNK == 0
             and message_id(self._chunk(pos)) == message, "receipt mismatch")
        if pos < self.base or pos in self.acked:
            return
        need(pos in self.flight, "unsent chunk")
        del self.flight[pos]
        self.acked.add(pos)
        while self.base in self.acked:
            self.acked.remove(self.base)
            self.base = min(len(self.data), self.base+CHUNK)
        self.credit += 1
        if self.credit >= self.window:
            self.window = min(WINDOW, self.window+1)
            self.credit = 0
