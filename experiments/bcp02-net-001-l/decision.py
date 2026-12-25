"""Offline one-use experiment for NET-001-L. No signing, sending or recovery API.

Trust the operator's directory, verified inputs and clock. The journal binds
their evidence digests and enforces ordering. It cannot verify the outside
world, protect against a VM snapshot rollback or authorize a live operation.
"""
from functools import wraps
from hashlib import sha256
import json
import os
import re
import stat
from threading import current_thread

from bcp.wire import Checkpoint
from review import encode, need, reserve_cost, review, terms, unique


def digest(value):
    need(type(value) is bytes and len(value) == 32 and any(value), "evidence digest")
    return value.hex()


def fresh(point, now):
    need(type(point) is Checkpoint and point.number > 0 and -5 <= now - point.timestamp <= 1800,
         "checkpoint age")
    digest(point.block_hash)
    digest(point.state_root)
    return point.encode().hex()


def check_copy(raw, expected_tip):
    """Check a bounded copy against an independently retained tip, without resuming."""
    digest(expected_tip)
    need(type(raw) is bytes and 0 < len(raw) <= 65536, "journal size")
    previous = bytes(32)
    rows = []
    for line in raw.splitlines(keepends=True):
        row = json.loads(line, object_pairs_hook=unique)
        need(type(row) is dict and line == encode(row) + b"\n" and
             type(row.get("sequence")) is int and row["sequence"] == len(rows) < 53
             and row.get("previous") == previous.hex(), "broken journal")
        rows.append(row)
        previous = sha256(line).digest()
    need(previous == expected_tip, "wrong journal tip")
    return rows


def _create(directory, identifier):
    """Use one fixed local private directory for all decisions, even after a crash."""
    need(re.fullmatch(r"[A-Za-z0-9-]{1,64}", identifier), "run id")
    root = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(root)
        need(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700, "journal directory")
        # Never unlink a slot, including on an incomplete first write.
        fd = os.open(identifier + ".jsonl", os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                     os.O_NOFOLLOW | os.O_APPEND, 0o600, dir_fd=root)
        try:
            os.fsync(root)
        except BaseException:
            os.close(fd)
            raise
        return fd
    finally:
        os.close(root)


def journal_operation(operation):
    """Stop permanently on validation or storage failures."""
    @wraps(operation)
    def checked(self, *args, **kwargs):
        need(os.getpid() == self._owner and current_thread() is self._writer, "wrong journal writer")
        try:
            need(self._fd is not None, "closed journal")
            return operation(self, *args, **kwargs)
        except BaseException:
            self.close()
            raise
    return checked


class Decision:
    """One serial caller. Only a fresh exclusive claim can obtain a writer."""

    def __init__(self, directory, envelope, *, reviewed, public_key, now, binding, checked):
        need(type(reviewed) is dict, "review inputs")
        self._reviewed = dict(reviewed)
        permit = review(envelope, reviewed=self._reviewed, public_key=public_key, now=now)
        self._terms = terms(self._reviewed)
        need(digest(binding) == self._terms["light_binding_sha256"], "light binding")
        checkpoint = fresh(checked, now)
        self._last_point = checked
        self._now = now
        self._owner = os.getpid()
        self._writer = current_thread()
        self._pending = self._gate = None
        self._transactions = set()
        self._spent = self._calls = self._events = 0
        self._stages = ["setup"] * self._terms["setup_calls"] + self._terms["mutation_order"]
        self._tip = bytes(32)
        self._fd = _create(directory, self._terms["run_id"])
        self._record(now, "claim", permit=permit, recheck=checkpoint)

    @property
    def tip(self):
        return self._tip

    def close(self):
        need(current_thread() is self._writer, "wrong journal writer")
        fd, self._fd = self._fd, None
        if fd is not None:
            os.close(fd)

    @journal_operation
    def _record(self, now, event, **fields):
        need(type(now) is int and self._now <= now < self._terms["not_after"], "time window")
        data = encode(dict(sequence=self._events, previous=self._tip.hex(), utc=now,
                           event=event, **fields)) + b"\n"
        need(os.write(self._fd, data) == len(data), "short write")
        os.fsync(self._fd)
        self._now = now
        self._events += 1
        self._tip = sha256(data).digest()
        return self._tip

    @journal_operation
    def reserve(self, now, *, stage, transaction, gas, fee_per_gas):
        """Record worst-case spend before any hypothetical submission."""
        need(self._pending is None and self._gate is None, "outstanding evidence")
        need(self._calls < len(self._stages) and stage == self._stages[self._calls], "step order")
        need((stage == "setup") == (now < self._terms["setup_deadline"]), "stage window")
        if self._calls == 0:
            fresh(self._last_point, now)
        tx = digest(transaction)
        need(tx not in self._transactions, "duplicate transaction")
        upper = reserve_cost(self._reviewed, spent=self._spent, calls=self._calls,
                             gas=gas, fee_per_gas=fee_per_gas)
        self._transactions.add(tx)
        self._pending = (stage, tx, gas, fee_per_gas)
        self._calls += 1
        return self._record(now, "reserve", call=self._calls, stage=stage, transaction=tx,
                            gas=gas, fee_per_gas=fee_per_gas, upper_wei=upper)

    @journal_operation
    def included(self, now, *, transaction, receipt, gas_used, gas_price, status):
        """Only after external inclusion and ABI checks. Unknown outcomes stay reserved."""
        need(self._pending is not None, "no reservation")
        stage, tx, gas, fee = self._pending
        need(stage != "setup" or now < self._terms["setup_deadline"], "setup deadline")
        need(digest(transaction) == tx and type(status) is int and status == 1, "failed receipt")
        need(type(gas_used) is int and 0 < gas_used <= gas and
             type(gas_price) is int and 0 <= gas_price <= fee, "receipt cost")
        self._spent += gas_used * gas_price
        self._pending = None
        if self._calls >= self._terms["setup_calls"]:
            self._gate = stage
        return self._record(now, "included", transaction=tx, receipt=digest(receipt),
                            gas_used=gas_used, gas_price=gas_price, spent_wei=self._spent)

    @journal_operation
    def observed(self, now, *, stage, point, evidence):
        """Bind the preceding stage to its independently checked snapshot and case record."""
        need(self._gate is not None and stage == self._gate, "unexpected observation")
        need(stage != "setup" or now < self._terms["setup_deadline"], "setup deadline")
        checkpoint = fresh(point, now)
        previous = self._last_point
        need(point.number > previous.number and point.timestamp > previous.timestamp
             and point.block_hash != previous.block_hash, "checkpoint did not advance")
        self._last_point = point
        self._gate = None
        result = self._record(now, "observed", stage=stage, checkpoint=checkpoint,
                              evidence=digest(evidence))
        if self._calls == len(self._stages):
            self.close()
        return result
