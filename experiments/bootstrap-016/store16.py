"""One local SQLite owner for H1-H4. No restored wall clock or signing state."""
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"bootstrap-015")]
from rotation16 import verify_fourth
from query15 import pack_notice, parse_notice, require
from ledger13 import Ledger, EPOCH, _keys
from bootstrap import digest
from audit7 import registry, snapshot


class Store(Ledger):
    """The H1-H3 ledger never interprets the new H4 registry schema."""

    def __init__(self, path, local, relay, clock_keys, pin, initial=None):
        require(type(pin) is bytes and len(pin) == 32 and any(pin), "successor pin")
        self.local, self.pin = local, pin
        super().__init__(path, local, relay, clock_keys, create=initial is not None)
        try:
            if initial is not None:
                first, second = initial
                self.put(first)
                self.put(second)
                with self.db:
                    self.db.execute("BEGIN IMMEDIATE")
                    self.db.execute("CREATE TABLE policy (id INTEGER PRIMARY KEY, pin BLOB, "
                                    "target INTEGER, fourth BLOB)")
                    self.db.execute("INSERT INTO policy VALUES(1,?,2,NULL)", (pin,))
                    self.db.execute("CREATE TABLE pulls (h INTEGER PRIMARY KEY, notice BLOB, "
                                    "used INTEGER, deadline INTEGER)")
            self._open()
        except BaseException:
            self.close()
            raise

    def _open(self):
        rows = self.db.execute("SELECT id,pin,target,fourth FROM policy").fetchall()
        require(len(rows) == 1 and rows[0][:2] == (1, self.pin), "changed policy")
        _, _, high, fourth = rows[0]
        self.heads = {}
        self.new_view = None
        seen, installed, _, attested, identity = self._meta()
        require(high in (2, 3, 4) and installed in (2, 3) and installed <= high
                and seen == (1 << installed)-1 and attested <= high, "stored heights")
        for h, at, selector, mask in ((1, 0, 0, 15), (2, 3, 0, 14), (3, 4, self.relay-2, 13)):
            if h <= installed:
                head, selected = self.known[h]
                require((head.timestamp, selected, self._frame(h)[190]) == (EPOCH+at, selector, mask),
                        "installed history")
                self.heads[h] = head
        rows = self.db.execute("SELECT h,notice,used,deadline FROM pulls ORDER BY h").fetchall()
        require([r[0] for r in rows] == list(range(3, high+1)), "incomplete pull history")
        for h, raw, used, deadline in rows:
            head = self._notice(raw)
            require(type(used) is int and 0 <= used <= 3 and type(deadline) is int
                    and (deadline == 0 if not used else (
                        h <= installed+1 and h <= attested and
                        (h+1)*1000+250*used <= deadline < (attested+1)*1000+4750)),
                    "reservation state")
            require(head.height == h and head.predecessor == self.heads[h-1].identity
                    and (h not in self.heads or self.heads[h] == head), "notice history")
            if h <= installed or h == 4 and fourth is not None:
                require(used > 0, "missing reservation")
            self.heads[h] = head
        if attested:
            require(self.heads[attested].identity == identity, "stored time binding")
        if fourth is not None:
            require(high == 4 and installed == 3, "missing H3")
            self.new_view = self._fourth(fourth)

    def _frame(self, h):
        return self.db.execute("SELECT frame FROM evidence WHERE height=?", (h,)).fetchone()[0]

    def _notice(self, raw):
        head = parse_notice(self.local, self.relay, raw)
        require(head.height in (3, 4) and head.timestamp == EPOCH+head.height+1
                and len(raw) == 379 and raw[186] == {3: 13, 4: 11}[head.height], "notice profile")
        return head

    def _conflict(self):
        with self.db:
            self.db.execute("UPDATE meta SET conflict=1")
        raise ValueError("registry conflict")

    def notice(self, raw):
        self._meta()
        head = self._notice(raw)
        h = head.height
        if h in self.heads:
            if self.heads[h] != head:
                self._conflict()
            return "KNOWN"
        require(h == max(self.heads)+1, "notice gap")
        if self.heads[h-1].identity != head.predecessor:
            self._conflict()
        with self.db:
            self.db.execute("INSERT INTO pulls VALUES (?,?,0,0)", (h, raw))
            self.db.execute("UPDATE policy SET target=? WHERE id=1", (h,))
        self.heads[h] = head
        return "RAISED"

    def state(self):
        state = super().state()
        state["target"] = max(self.heads)
        if self.new_view is not None:
            cp = self.new_view.checkpoint
            state.update(installed=4, identity=cp.block_hash.hex(), timestamp=(cp.timestamp-EPOCH)*1000)
        state["budgets"] = [list(row) for row in self.db.execute(
            "SELECT h,used,deadline FROM pulls ORDER BY h")]
        return state

    def attest(self, ms, height, identity):
        require(height == max(self.heads) and identity == self.heads[height].identity,
                "time target")
        super().attest(ms, height, identity)

    def reserve(self, interval):
        state = self.state()
        target, h = state["target"], state["installed"]+1
        if not interval or state["attested"] != target:
            return "NO_TIME"
        if h > target:
            return "CURRENT"
        low, high = interval
        issue = (self.heads[target].timestamp-EPOCH)*1000
        if not issue <= low <= high < issue+4500:
            return "OUT_OF_TIME"
        _, used, deadline = state["budgets"][h-3]
        if used == 3:
            return "EXHAUSTED"
        if low < deadline:
            return "WAIT"
        with self.db:
            result = self.db.execute("UPDATE pulls SET used=used+1,deadline=? "
                                     "WHERE h=? AND used=? AND deadline=?",
                                     (high+250, h, used, deadline))
            require(result.rowcount == 1, "reservation change")
        return h, self.heads[h].identity, used+1, target

    def _fourth(self, frame):
        view = verify_fourth(self.local, self.relay, self.pin, self._frame(3), frame)
        require(view.checkpoint.block_hash == self.heads[4].identity, "unexpected H4")
        node = view.nodes[self.relay]
        require(node.signing_key not in self.keys and node.encryption_key not in self.keys,
                "clock key overlap")
        return view

    def install(self, frame):
        state = self.state()
        h = state["installed"]+1
        require(h <= state["target"] and state["budgets"][h-3][1] > 0, "no pending record")
        head = self._notice(pack_notice(self.relay, frame))
        require(head.height == h, "unexpected update height")
        if head != self.heads[h]:
            self._conflict()
        if h == 3:
            require(frame[19] == self.relay-2, "wrong withdrawal")
            self.put(frame)
        else:
            view = self._fourth(frame)
            with self.db:
                self.db.execute("UPDATE policy SET fourth=? WHERE id=1", (frame,))
            self.new_view = view
        return "INSTALLED" if h == state["target"] else "HISTORY"

    def view(self):
        state = self.state()
        require(state["installed"] == state["target"] >= 3, "incomplete state")
        if self.new_view is not None:
            return self.new_view
        keys = _keys(self.pairs)
        rows = [[keys[n].hex(), keys[n+1].hex()] for n in range(0, 8, 2)]
        src = self.relay-2
        data = registry(rows, [src, 3-src])
        return snapshot(self.heads[3], data, profile=self.pins.profile, namespace=self.pins.namespace)
