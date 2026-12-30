"""NODE-002. There is no data descriptor until every role passes recovery."""
from contextlib import ExitStack, contextmanager
from pathlib import Path
import socket

from ipc_api import canonical, check, decode_hex, public, read, send, sha, sign
from local_node import Running
from local_service import Ed25519PrivateKey, SCHEMA, Reject, Sender, digest, reply
from storage import (create, elapsed, notice_state, pinned, prepare, validate, write_mark)
from transfer import CHUNK, parse

SCHEMA["enqueue"] = {"body"}


class Offline:
    family, type = socket.AF_UNIX, socket.SOCK_DGRAM

    def settimeout(self, seconds):
        pass


class Persistent(Running):
    def __init__(self, identity, registry, ports, origin, folder):
        self.epoch = origin
        self.queued = None
        super().__init__(identity,registry,ports,origin["tick"],folder)

    def step(self):
        self.node.ms = elapsed(self.epoch)

    @contextmanager
    def notice_change(self):
        # The consumed flag and its local guard are changed together.
        self.db.execute("BEGIN IMMEDIATE")
        try:
            check(notice_state(self.store) == pinned(self.store,"notice"), "notice state")
            yield
            write_mark(self.store,"notice",notice_state(self.store))
            self.db.commit()
        except BaseException:
            self.db.rollback()
            raise

    def notice(self, action, tid, args):
        with self.notice_change():
            return super().notice(action,tid,args)

    def data(self, decision, via):
        if parse(decision.plaintext)[0] == 1:
            with self.notice_change():
                return super().data(decision,via)
        return super().data(decision,via)

    def dispatch(self, action, tid, args):
        self.step()
        if action != "enqueue":
            if self.queued and action == "write":
                return reply("CONFLICT")
            return super().dispatch(action,tid,args)
        reason = self.authority()
        if reason or self.store.role != "A":
            return reply(reason or "ACCESS_DENIED")
        try:
            raw = decode_hex(args["body"])
            check(1 <= len(raw) <= 4096, "queue limit")
        except ValueError:
            return reply("INVALID")
        if self.tx:
            if self.store.tid != tid or self.queued != raw:
                return reply("CONFLICT")
            return self.position()
        if self.db.execute("SELECT id FROM notice WHERE tid=?",(tid,)).fetchone():
            return reply("CONFLICT")
        # A partial initialization across the two databases blocks the next launch.
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.store.begin(tid)
            write_mark(self.store,"queue",tid+raw)
            self.db.commit()
        except BaseException:
            self.db.rollback()
            raise
        self.tx = Sender(self.cursor,(tid,len(raw),digest(raw)))
        self.queued = raw
        return self.position()

    def snapshot(self):
        # This periodic work continues even if no client connects again.
        p = self.tx
        if self.queued and p and p.base < p.length and not p.pending and not (
                p.state["cancelled"] or p.state["stopped"] or self.authority()):
            try:
                raw = p.write(p.base,self.queued[p.base:p.base+CHUNK])
                self.attempt(raw)
            except Reject as err:
                if err.code != "NO_AUTHORIZED_ROUTE":
                    raise
                self.tally["no_route"] += 1
        super().snapshot()

    def attempt(self, raw):
        reason = self.authority()
        if reason:
            return reply(reason)
        events = self.node.observed
        before = len(events)
        result = super().attempt(raw)
        if len(events) > before:
            sent, = events[before:]
            check(sent["kind"] == 5 and sent["direction"] == "tx", "unexpected send")
            # reserve() durably charges this attempt before emission. Extend
            # its deadline to five seconds after send returns, before any
            # incoming receipt. A later log flush is not a transmission time.
            sent["sent_ms"] = elapsed(self.epoch)
            self.flush(self.link_log)
            self.tx.update(due=sent["sent_ms"]+5000)
        return result

    def connect(self):
        super().connect()
        send(self.control,dict(sessions={str(k):sha(v) for k,v in self.node.sids.items()}))


def actor(fd):
    with ExitStack() as stack:
        ctrl = stack.enter_context(socket.socket(fileno=fd))
        cmd = read(ctrl)
        role, first = cmd["role"],cmd["first"]
        folder = Path(cmd["work"])
        folder.mkdir(mode=0o700)
        store, info = prepare(Path(cmd["home"])/role,role,first)
        send(ctrl,dict(role=role,info=info))
        config = read(ctrl)
        if config.get("abort"):
            return
        profile = config["manifest"]
        fingerprint = sha(canonical(profile))
        check(profile["peers"][role] == info, "changed local peer")
        peers = "RS" if role in "AB" else "AB"
        registry = {r: v["net"] for r,v in profile["peers"].items()}
        from retry_service import Retrying
        node = Retrying(store,registry,{r:Offline() for r in peers},profile["origin"],folder)
        stack.callback(node.close)
        validate(node,fingerprint,first)
        if first:
            send(ctrl,{"created":role})
            return
        listener = app = None
        if role in "AB":
            app = Ed25519PrivateKey.generate()
            create(folder/"client.key",app.private_bytes_raw())
            listener = stack.enter_context(socket.socket(socket.AF_UNIX,socket.SOCK_STREAM))
            listener.bind(str(folder/"api"))
            listener.listen(4)
        # Bind fresh access credentials to this launch under the enrolled service key.
        key = Ed25519PrivateKey.generate()
        ep = dict(launch=config["launch"], role=role, profile=fingerprint,
                  pin=public(key), app=public(app) if app else None)
        proof = sign(store.key,["access/2",ep])
        store.key = key
        node.server = ep["pin"]
        if role == "A":
            store.owner = ep["app"]
        if role == "B":
            store.supplier = ep["app"]
        send(ctrl,dict(role=role,proof=proof.hex()))
        ctrl.settimeout(15)
        flag, fds, flags, _ = socket.recv_fds(ctrl,1,2)
        if flag in (b"",b"Q"):
            return
        check(flag == b"L" and len(fds) == 2 and not flags & socket.MSG_CTRUNC, "link handoff")
        for peer,link_fd in zip(peers,fds):
            sock = stack.enter_context(socket.socket(fileno=link_fd))
            check(sock.family == socket.AF_UNIX and sock.type == socket.SOCK_DGRAM, "wrong link")
            sock.settimeout(4)
            port, = [p for p in node.node.ports.values() if p.other == peer]
            port.socket = sock
        node.control = ctrl
        log = stack.enter_context((folder/"events.jsonl").open("xb",buffering=0))
        node.link_log = log
        node.serve(ctrl,listener,log)
