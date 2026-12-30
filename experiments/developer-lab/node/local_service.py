from dataclasses import replace
import os, socket, sqlite3, time
from types import SimpleNamespace
from cryptography.exceptions import InvalidSignature
from fixture import (DualPeer, Fixture, IDS, BASE, POINT, LINKS, BoundJournal, Ed25519PrivateKey,
                     Runtime, X25519PrivateKey, rule, edges, build, digest, uint)
from bcp.wire import Checkpoint, Reject, decode_ethernet, require
from ipc_api import canonical, check, decode_hex, public, read, send, sha, sign, verify
from ipc_api import check as need
from select_path import choose
from transfer import ACK, CHUNK, HEADER, datagram, message_id, parse
from durable import Cursor, DurableReceiver, manifest
from file_transfer import file_hash
class Policy(Fixture):
    """The unit of change is a local, modeled observation. No chain reader."""
    def withdraw(self):
        old = self.state
        policies = dict(old.connections)
        k = rule(1, 2)
        policies[k] = replace(policies[k], status=2)
        cp = Checkpoint(2, digest(b"next block"), digest(b"withdraw A to B"), BASE+1)
        latest = replace(old, checkpoint=cp, connections=policies)
        self.view = replace(self.view, latest=latest,
                            attestation=replace(self.view.attestation, latest_extends_packet=True))

    def read(self, scope, *, now, clock_trusted, packet_checkpoint, confirmed_core_checkpoint):
        require(scope == self.scope and clock_trusted
                and packet_checkpoint in (None, POINT)
                and confirmed_core_checkpoint in (None, POINT, self.view.latest.checkpoint),
                "STATE_UNAVAILABLE")
        return SimpleNamespace(view=self.view)

class Node(DualPeer):
    fixture_type = Policy

    def prepare(self, target, via, body, message, receipt_hash=None):
        path = (self.nft, via.nft, target.nft)
        opts = dict(path=path, edges=edges(path), connection=rule(self.nft, target.nft),
                    session=self.sids[via.nft], sequence=self.next_seq(via.nft), key=self.key)
        clock = self.instant
        if receipt_hash is not None:
            return self.core.send_packet(6, body, message, os.urandom(32), receipt_hash, **opts, **clock)
        return self.core.prepare_data(plaintext=body, message=message, packet_id=os.urandom(32),
                                      expires=clock["now"]+60, **opts, **clock)

def handoff(node, peer, packet):
    """Extra queue rule in this serial model. Ordinary receive checks still apply."""
    f = packet.fields
    i = f['hop_index']
    need(f['path'][i:i+2] == (node.nft, peer.nft), "not this link")
    clock = node.instant
    view = node.core.state(checkpoint=f['checkpoint'], **clock).view
    node.core._core._clock(clock['now'], True, f['issued'], f['expires'])
    view.authorize_path(f['path'], f['edges'], connection=(f['rule'], f['version']),
                        traffic=f['traffic'], size=len(f['ciphertext']), max_hops=f['max_hops'])
    node.core.active(f['session'], peer.nft, clock['now'], clock['monotonic'], view)

LABEL = {value: key for key, value in IDS.items()}

class Identity:
    """One local application pin, network identity and restart secret for a role."""
    def __init__(self, path, role, pin, reopen):
        check(path.is_dir() and not path.is_symlink() and path.stat().st_mode & 0o077 == 0,
              "private role directory")
        self.role, self.path = role, path
        self.owner = pin if role == "A" else None
        self.supplier = pin if role == "B" else None
        if role in "AB":
            decode_hex(pin, 32)
        else:
            check(pin is None, "relay cannot be an application")
        f = path/"local.sqlite"
        if not reopen:
            check(not any(path.iterdir()), "fresh directory")
        self.db = sqlite3.connect(f.as_uri()+("?mode=rw" if reopen else "?mode=rwc"),
                                  uri=True, isolation_level=None)
        db = self.db
        db.execute("PRAGMA synchronous=FULL")
        if not reopen:
            db.execute("CREATE TABLE peer(role TEXT PRIMARY KEY, pin TEXT, material BLOB, "
                       "scope BLOB, tid BLOB, withdrawn INTEGER, failed INTEGER)")
            db.execute("INSERT INTO peer VALUES(?,?,?,NULL,NULL,0,0)", (role, pin, os.urandom(128)))
            db.execute("CREATE TABLE notice(id INTEGER PRIMARY KEY CHECK(id=1), "
                       "tid BLOB, raw BLOB, consumed INTEGER)")
            if role == "B":
                (path/"delivery").mkdir(mode=0o700)
        check(db.execute("PRAGMA integrity_check").fetchall() == [("ok",)], "role database")
        old, material, self.scope, self.tid, withdrawn, stopped = db.execute(
            "SELECT pin,material,scope,tid,withdrawn,failed FROM peer WHERE role=?", (role,)).fetchone()
        check(old == pin and len(material) == 128, "role binding")
        self.revoked, self.failed = bool(withdrawn), bool(stopped)
        self.signing = Ed25519PrivateKey.from_private_bytes(material[:32])
        self.encryption = X25519PrivateKey.from_private_bytes(material[32:64])
        self.key = Ed25519PrivateKey.from_private_bytes(material[64:96])
        self.secret = material[96:]
        self.reopen = reopen

    def registration(self):
        return [public(self.signing), public(self.encryption)]

    def bind(self, registrations, profile):
        check(registrations[self.role] == self.registration(), "local registration")
        value = digest(b"STREAM-032/1\0" + profile + POINT.encode() +
                       canonical([self.role, self.owner, self.supplier, registrations]))
        if self.reopen:
            check(self.scope == value, "profile or public identity changed")
        else:
            self.db.execute("UPDATE peer SET scope=?", (value,))
            self.scope = value

    def begin(self, tid):
        check(self.tid is None and self.db.execute(
            "UPDATE peer SET tid=? WHERE tid IS NULL", (tid,)).rowcount == 1, "transfer in use")
        self.tid = tid

class Port:
    """No frame filtering. The peer at the far end holds the other descriptor."""
    def __init__(self, sock, node, other):
        self.socket, self.node, self.other = sock, node, other
        check(sock.family == socket.AF_UNIX and sock.type == socket.SOCK_DGRAM, "local port")
        sock.settimeout(4)

    def fileno(self):
        return self.socket.fileno()

    def note(self, direction, raw):
        check(14 <= len(raw) <= 1514, "length")
        dest, src, f = decode_ethernet(raw, self.node.profile)
        left, right = (self.node.role, self.other)
        if direction == "rx":
            left, right = right, left
        check(src == self.node.links[IDS[left]] and
              dest == (b"\xff"*6 if f.kind == 1 else self.node.links[IDS[right]]), "wrong port")
        event = dict(direction=direction, role=self.node.role, peer=self.other, kind=f.kind,
                     h=sha(raw), size=len(raw))
        if f.kind >= 5:
            event.update(packet=f.fields["packet"].hex(), message=f.fields["message"].hex(),
                         immutable=sha(f.fields["immutable"]), hop=f.fields["hop_index"])
        self.node.observed.append(event)

    def send(self, raw):
        check(self.socket.send(raw) == len(raw), "short send")
        self.note("tx", raw)

    def recv(self):
        raw = self.socket.recv(65536)
        self.note("rx", raw)
        return raw

class Endpoint(Node):
    def __init__(self, store, public_keys, sockets):
        role = store.role
        config = dict(role=role, elapsed=0, public=public_keys, restricted=False)
        key = dict(signing=store.signing.private_bytes_raw().hex(),
                   encryption=store.encryption.private_bytes_raw().hex())
        super().__init__(config, {}, key)
        self.journal.close()
        store.bind(public_keys, self.profile)
        db = store.path/"network.sqlite"
        check(not store.reopen or (db.is_file() and db.stat().st_size), "missing network history")
        self.journal = BoundJournal(str(db), self.profile, self.nft)
        check(self.journal.db.execute("PRAGMA integrity_check").fetchall() == [("ok",)], "journal")
        if store.reopen:
            check(self.journal.saved_checkpoint() is not None, "lost checkpoint")
        self.core = Runtime(self.fixture, self.journal, self.fixture.scope, self.nft,
                            self.links[self.nft], decryption_key=store.encryption if role in "AB" else None)
        self.observed = []
        self.ms = 0
        for a, b in LINKS:
            for local, remote in ((a, b), (b, a)):
                if local[0].upper() == role:
                    other = remote[0].upper()
                    self.nic[IDS[other]] = local
                    self.ports[local] = Port(sockets[other], self, other)
        check(len(self.ports) == len(sockets) == 2, "wrong topology")

    @property
    def instant(self):
        # Runtime charges wall time spent reading a proof. Preserve that time
        # while the deterministic harness advances the separate retry schedule.
        return dict(now=BASE+self.ms//1000,
                    monotonic=time.monotonic()+self.ms/1000, clock_trusted=True)

    def establish(self, other):
        peer = IDS[other]
        src, dst = (self.nft, peer) if self.role in "RS" else (peer, self.nft)
        sid = self.session(self.fixture.state, self.nic[peer], src, dst)
        self.sids[peer] = sid
        return sha(sid)

    def choose(self, raw, available):
        up = {n: (sid,) for n, sid in self.sids.items() if LABEL[n] in available}

        def pick(bundle, now, mono):
            require(bundle.view.latest.connections[rule(1,2)].status == 1, "POLICY_DENIED")
            return choose(self.core._core, destination=2, connection=(rule(1, 2), 1), up=up,
                          traffic=0, size=len(raw)+16, now=now, monotonic=mono, clock_trusted=True)

        path = self.core._invoke(POINT, pick, **self.instant)
        via = path.nodes[1]
        check(path.nodes == (1, via, 2) and path.edges == edges(path.nodes)
              and path.session == self.sids[via], "selection")
        return via

    def emit(self, target, via, body, message, receipt_hash=None):
        frame = self.prepare(SimpleNamespace(nft=target), SimpleNamespace(nft=via),
                             body, message, receipt_hash)
        self.transmit(via, frame)

    def transmit(self, peer, frame):
        handoff(self, SimpleNamespace(nft=peer), frame)
        self.send(self.nic[peer], peer, frame)

    def accept(self, other):
        peer = IDS[other]
        raw = self.read(self.nic[peer])
        decision = self.core.receive(raw, **self.instant)
        f = decision.frame
        fields = f.fields
        self.observed[-1]["decision"] = decision.disposition or decision.action
        if f.kind == 4:
            check(decision.action == "CACHE_ROUTE", "announcement")
            if self.role in "RS":
                self.export(f, destination=peer)
            return
        check(f.kind in (5, 6), "unexpected frame")
        if self.role in "RS":
            check(decision.action == "FORWARD" and decision.plaintext is None, "relay")
            nxt = fields["path"][fields["hop_index"]+2]
            out = self.core.forward(f, self.sids[nxt], self.next_seq(nxt), self.key, **self.instant)
            self.transmit(nxt, out)
            return
        check(decision.action == "DELIVER", "delivery")
        return decision

LIMIT = 32768

def record(meta, pos, body):
    identity, size, checksum = meta
    check(type(pos) is int and 0 <= pos < size and pos % CHUNK == 0
          and len(body) == min(CHUNK, size-pos), "chunk bounds")
    return HEADER.pack(b"IXT1", 2, 0, len(body), identity, pos, size, checksum) + body

class Pair:
    def update(self, **patch):
        new = {**getattr(self, "state", {}), **patch}
        self.tx.store(self.meta, **new)
        self.state = new  # Expose only committed state to the application.

    @property
    def pending(self):
        value = self.state["pending"]
        return decode_hex(value) if value else None

    @property
    def base(self):
        return self.state["base"]

    @property
    def length(self):
        return self.meta[1]

    def validate(self):
        identity, total, checksum = self.meta
        check(0 < total <= LIMIT and 0 <= self.base <= total
              and (self.base == total or self.base % CHUNK == 0), "sender bounds")
        if self.pending:
            kind, tid, pos, size, whole, _ = parse(self.pending)
            check(kind == 2 and (tid, size, whole) == self.meta and pos == self.base
                  and 1 <= self.state["attempts"] <= 3, "pending record")
        else:
            check(self.state["attempts"] == self.state["due"] == 0, "counter mismatch")
        saved = {}
        # Reconstruct the confirmed prefix from verified request/receipt pairs,
        # not from a file length, a pending write or the number of receipts.
        for raw, in self.tx.db.execute("SELECT plaintext FROM requests WHERE source=?",
                                       (uint(1, 32),)):
            kind, tid, pos, size, whole, _ = parse(raw)
            if kind == 2:
                check((tid, size, whole) == self.meta and pos not in saved, "journal scope")
                if pos < self.base:
                    self.tx.acknowledged(raw, ACK.pack(identity, pos))
                    saved[pos] = raw
                else:
                    check(raw == self.pending and pos == self.base, "unbound outstanding data")
        check(sorted(saved) == list(range(0, self.base, CHUNK)), "sender gap")

    def completion(self):
        raw = self.pending
        if not raw:
            return False
        row = self.tx.db.execute("SELECT phase FROM receipts WHERE source=? AND message=?",
                                 (uint(1, 32), message_id(raw))).fetchone()
        if row != (2,):
            return False
        self.tx.acknowledged(raw, ACK.pack(self.meta[0], self.base))
        self.update(base=min(self.length, self.base + CHUNK), pending=None, attempts=0, due=0)
        return True

    def write(self, pos, body):
        raw = record(self.meta, pos, body)
        if pos < self.base:
            old = self.tx.db.execute("SELECT plaintext FROM requests WHERE source=? AND message=?",
                                      (uint(1, 32), message_id(raw))).fetchone()
            return "STORED" if old == (raw,) else "CONFLICT"
        if pos != self.base or self.pending and self.pending != raw:
            return "CONFLICT"
        return raw

    def reserve(self, raw, now):
        count = self.state["attempts"] + 1
        check(count <= 3 and now >= self.state["due"], "attempt budget")
        self.update(pending=raw.hex(), attempts=count, due=now+5000)

    def read(self, offset):
        check(self.sink.complete and not self.sink.failed, "unsealed output")
        file = self.sink._data.file
        check(os.path.samestat(self.sink.result().lstat(), os.fstat(file.fileno()))
              and file_hash(file, self.length)[0] == self.meta[2], "output changed")
        raw = os.pread(file.fileno(), min(CHUNK, self.length-offset), offset)
        check(len(raw) == min(CHUNK, self.length-offset), "short output")
        return raw

SCHEMA = {"open_stream": {"size", "digest"}, "write": {"offset", "body"}, "read": {"offset"},
          "send_datagram": {"body"}, "receive_datagram": set(), "status": set(),
          "cancel": set(), "resume": set()}

def reply(status, confirmed=0, total=0, raw=None):
    return dict(status=status, confirmed=confirmed, total=total,
                body=None if raw is None else raw.hex())

class Service:
    def call(self, cmd, nonce):
        try:
            check(cmd.keys() == {"action", "caller", "transfer", "args", "proof"}, "envelope")
            action, caller, args = cmd["action"], cmd["caller"], cmd["args"]
            check(type(action) is str and type(args) is dict and args.keys() == SCHEMA[action],
                  "command")
            permit = self.store.supplier if action in ("read", "receive_datagram") else self.store.owner
            check(caller == permit, "local role")
            tid = decode_hex(cmd["transfer"], 16)
            check(any(tid), "transfer ID")
            verify(caller, decode_hex(cmd["proof"]), ["call/stream/1", nonce, caller, action,
                                                       cmd["transfer"], args, self.server])
        except (ValueError, KeyError, TypeError, RecursionError, InvalidSignature):
            return reply("ACCESS_DENIED")
        try:
            return self.dispatch(action, tid, args)
        except Reject as err:
            return reply(err.code if err.code in ("STATE_STALE", "STATE_UNAVAILABLE",
                         "NO_AUTHORIZED_ROUTE", "POLICY_DENIED") else "INCONCLUSIVE")
        except (ValueError, OSError, sqlite3.Error):
            self.halt()
            return reply("INCONCLUSIVE")

    def one(self, ch):
        nonce = os.urandom(32).hex()
        try:
            send(ch, dict(nonce=nonce, proof=sign(self.store.key, ["stream/1", nonce]).hex()))
            command = read(ch)
        except (ValueError, RecursionError, ConnectionError, EOFError, TimeoutError):
            return
        response = self.call(command, nonce)
        proof = sign(self.store.key, ["reply/stream/1", nonce, sha(canonical(command)), response])
        try:
            send(ch, dict(value=response, proof=proof.hex()))
        except (ConnectionError, TimeoutError):
            return

class ExitPoint(Exception):
    pass

class CursorSender(Pair):
    """Reuse the incremental sender operations only. No receive cursor or database."""
    def __init__(self, tx, meta=None):
        self.tx = tx
        if meta is not None:
            self.meta = meta
            self.update(base=0, pending=None, attempts=0, due=0, cancelled=False, stopped=False)
        else:
            state = tx.load()
            self.meta = manifest(state)
            self.state = {k: state[k] for k in ("base", "pending", "attempts", "due",
                                               "cancelled", "stopped")}
            self.validate()

class Split:
    one, call = Service.one, Service.call

    def __init__(self, store, registration, ports):
        self.store = store
        self.node = n = Endpoint(store, registration, ports)
        self.server = public(store.key)
        self.mode = "unavailable"
        self.available = ""
        self.fault = "none"
        self.tx = self.sink = None
        self.db = store.db
        if store.role in "AB":
            self.cursor = Cursor(n.journal, store.secret, store.scope, 1, 2,
                                 "tx" if store.role == "A" else "rx", self.cut)
            if store.tid and not store.revoked and not store.failed:
                try:
                    if store.role == "A":
                        self.tx = Sender(self.cursor)
                        check(self.tx.meta[0] == store.tid, "sender scope")
                    else:
                        self.sink = DurableReceiver(self.cursor, store.path/"delivery")
                        check(self.sink.manifest[0] == store.tid, "receiver scope")
                except (ValueError, sqlite3.Error, OSError):
                    self.halt()

    def close(self):
        if self.sink:
            self.sink.close()
        self.node.journal.close()
        self.db.close()

    def halt(self):
        self.store.failed = True
        self.db.execute("UPDATE peer SET failed=1")

    def cut(self, phase):
        if phase == self.fault and phase in ("after-commit", "after-receipt", "after-sync"):
            raise ExitPoint(phase)

    def authority(self):
        if self.store.revoked:
            return "POLICY_DENIED"
        if self.store.failed:
            return "INCONCLUSIVE"
        if self.mode == "stale":
            self.node.fixture.view.check(self.node.profile, POINT, BASE + 1801)
            raise AssertionError("admitted stale state")
        if self.mode != "fresh":
            return "STATE_UNAVAILABLE"
        self.node.core.state(checkpoint=POINT, **self.node.instant)

    def position(self, status=None):
        p = self.tx
        if status is None:
            if p.state["cancelled"]:
                status = "CANCELLED"
            elif p.state["stopped"]:
                status = "INCONCLUSIVE"
            elif p.base == p.length:
                status = "COMPLETE"
            else:
                status = "PENDING" if p.pending else "ACTIVE"
        return reply(status, p.base, p.length)

    def attempt(self, raw):
        n, p = self.node, self.tx
        if p.pending:
            if p.completion() or n.ms < p.state["due"]:
                return self.position()
            if p.state["attempts"] == 3:
                p.update(stopped=True)
                return self.position()
        via = n.choose(raw, self.available)
        p.reserve(raw, n.ms)
        n.emit(2, via, raw, message_id(raw))
        return self.position()

    def notice(self, action, tid, args):
        row = self.db.execute("SELECT tid,raw,consumed FROM notice WHERE id=1").fetchone()
        if action == "receive_datagram":
            if not row or row[0] != tid or row[2]:
                return reply("UNKNOWN")
            kind, identity, _, size, _, body = parse(row[1])
            check(kind == 1 and identity == tid, "notice manifest")
            self.cursor.delivered(row[1])
            self.db.execute("UPDATE notice SET consumed=1")
            return reply("DATA", total=size, raw=body)
        if row or tid == self.store.tid or self.tx and self.tx.pending:
            return reply("CONFLICT")
        try:
            body = decode_hex(args["body"])
            raw = datagram(tid, body)
        except ValueError:
            return reply("INVALID")
        via = self.node.choose(raw, self.available)
        self.db.execute("INSERT INTO notice VALUES(1,?,?,0)", (tid, raw))
        self.node.emit(2, via, raw, message_id(raw))
        return reply("SENT", total=len(body))

    def dispatch(self, action, tid, args):
        denied = self.authority()
        if denied:
            return reply(denied)
        if (self.store.role == "B") != (action in ("read", "receive_datagram")):
            return reply("ACCESS_DENIED")
        if action in ("send_datagram", "receive_datagram"):
            return self.notice(action, tid, args)
        if action == "open_stream":
            if type(args["size"]) is not int or not 1 <= args["size"] <= LIMIT:
                return reply("INVALID")
            try:
                meta = (tid, args["size"], decode_hex(args["digest"], 32))
            except ValueError:
                return reply("INVALID")
            if self.tx:
                return self.position() if self.tx.meta == meta else reply("CONFLICT")
            if self.db.execute("SELECT 1 FROM notice WHERE tid=?", (tid,)).fetchone():
                return reply("CONFLICT")
            self.store.begin(tid)
            self.tx = Sender(self.cursor, meta)
            return self.position()
        if tid != self.store.tid:
            return reply("UNKNOWN")
        if action == "read":
            pos = args["offset"]
            length = self.sink.manifest[1]
            if type(pos) is not int or pos < 0 or pos >= length or pos % CHUNK:
                return reply("INVALID")
            if not self.sink.complete:
                return reply("PENDING", total=length)
            return reply("DATA", total=length, raw=Pair.read(self, pos))
        p = self.tx
        if p.state["cancelled"] or p.state["stopped"] or action == "status":
            return self.position()
        if action == "cancel":
            if p.pending:
                p.completion()
            if p.base == p.length:
                return self.position("ALREADY_COMPLETE")
            p.update(cancelled=True)
            return self.position()
        if action == "resume":
            return self.attempt(p.pending) if p.pending else self.position()
        check(action == "write", "method")
        try:
            raw = p.write(args["offset"], decode_hex(args["body"]))
        except ValueError:
            return reply("INVALID")
        return self.position(raw) if type(raw) is str else self.attempt(raw)

    @property
    def length(self):
        return self.sink.manifest[1]

    @property
    def meta(self):
        return self.sink.manifest

    def data(self, decision, via):
        raw, f = decision.plaintext, decision.frame.fields
        check(self.node.role == "B" and f["source"] == 1 and f["destination"] == 2
              and f["message"] == message_id(raw) and f["request_hash"] == digest(raw),
              "request binding")
        kind, tid, pos, size, whole, _ = parse(raw)
        row = self.db.execute("SELECT tid,raw FROM notice WHERE id=1").fetchone()
        if kind == 1:
            check(tid != self.store.tid and (row is None or row == (tid, raw)), "notice reuse")
            self.cursor.delivered(raw)
            if not row:
                self.db.execute("INSERT INTO notice VALUES(1,?,?,0)", (tid, raw))
            return
        check(size <= LIMIT and (not row or tid != row[0]), "transfer scope")
        if not self.sink:
            check(pos == 0, "missing prefix")
            self.store.begin(tid)
            self.sink = DurableReceiver(self.cursor, self.store.path/"delivery", (tid,size,whole))
        result = self.sink.accept(raw)
        check(result == ACK.pack(tid, pos), "stored offset")
        if self.fault == "lose":
            return
        phase = 1 if self.fault == "accepted" else 2
        if self.fault == "wrong_offset":
            result = ACK.pack(tid, pos+CHUNK)
        receipt = build.receipt_plaintext(1, f["message"], digest(raw), phase,
                                         result if phase == 2 else b"")
        self.node.emit(1, via, receipt, f["message"], digest(raw))

    def receipt(self, decision):
        f, p = decision.frame.fields, self.tx
        check(self.node.role == "A" and f["source"] == 2 and f["destination"] == 1
              and decision.disposition == "RECEIPT" and p, "receipt binding")
        if not p.pending or message_id(p.pending) != f["message"]:
            # The core has correlated this receipt to an earlier stored request.
            return
        if p.state["cancelled"] or p.state["stopped"]:
            return
        self.cut("after-receipt")
        if decision.plaintext == build.receipt_plaintext(1, f["message"], digest(p.pending), 1):
            return
        check(decision.plaintext == build.receipt_plaintext(
            1, f["message"], digest(p.pending), 2, ACK.pack(self.store.tid, p.base)),
            "wrong offset")
        check(p.completion(), "unconfirmed receipt")


def tick_ms():
    return time.monotonic_ns()//1_000_000


class LiveEndpoint(Endpoint):
    @property
    def instant(self):
        now = time.monotonic()
        return dict(now=BASE+(tick_ms()-self.origin)//1000,monotonic=now,clock_trusted=True)


Endpoint = LiveEndpoint

from retry_policy import Schedule


class Sender(Schedule,CursorSender):
    pass
