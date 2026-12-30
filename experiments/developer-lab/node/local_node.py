"""Event-driven IPvX file service on a single local development host."""
from collections import Counter
from contextlib import ExitStack
import os
from pathlib import Path
import select
import socket
import sqlite3
import time

from ipc_api import canonical, check, public, read, send, sign
from local_service import (BASE, POINT, IDS, LABEL, Identity, Split, Reject,
                           Ed25519PrivateKey, rule)


def publish(path, raw):
    tmp = path.with_suffix(".writing")
    with tmp.open("xb") as f:
        f.write(raw)
    os.replace(tmp, path)


def tick():
    return time.monotonic_ns()//1_000_000


class ShortCall:
    """Bound time spent on one unresponsive IPC client, including partial reads."""
    def __init__(self, sock):
        self.socket, self.end = sock, time.monotonic()+0.5
        self.recv, self.sendall = sock.recv, sock.sendall

    def settimeout(self, requested):
        left = self.end-time.monotonic()
        if left <= 0:
            raise TimeoutError("local request expired")
        self.socket.settimeout(min(left,requested))


class Running(Split):
    def __init__(self, identity, registry, ports, origin, folder):
        super().__init__(identity,registry,ports)
        self.origin, self.folder = origin, folder
        self.node.origin = origin
        self.mode, self.available = "fresh", "RS"
        self.tally, self.last = Counter(), None
        self.last_state = None
        self.step()

    def step(self):
        self.node.ms = tick()-self.origin
        check(0 <= self.node.ms <= 150000, "clock outside local lease")

    def dispatch(self, action, tid, args):
        self.step()
        return super().dispatch(action, tid, args)

    def connect(self):
        n = self.node
        # The initiators each call A then B. Both responders listen first on R.
        # The second responder-side HELLO must be more than one second later.
        order = "RS" if n.role in "AB" else "AB"
        for peer in order:
            if peer == "S":
                time.sleep(1.15)
            self.step()
            n.establish(peer)
        self.step()
        n.core.state(**n.instant)

    def offer(self):
        n = self.node
        if n.role in "AB":
            for who in "RS":
                n.announce(IDS[who])

    def visible(self):
        n = self.node
        paths = {}
        if n.role in "AB":
            target = 3-n.nft
            for offer in n.core.routes(POINT, **n.instant):
                f = offer.fields
                via = f["path"][0]
                if f["path"] == (via,target) and f["session"] == n.sids[via]:
                    view = n.core.state(checkpoint=POINT,**n.instant).view
                    weight = view.authorize_path((n.nft,via,target),
                        ((rule(n.nft,via),1), *f["edges"]), connection=(rule(n.nft,target),1),
                        traffic=0, size=224, max_hops=2)
                    paths[LABEL[via]] = weight
        return paths

    def snapshot(self):
        n = self.node
        state = dict(role=n.role, paths=self.visible(), last_data_via=self.last,
                     counters=dict(self.tally), failed=bool(self.store.failed))
        if self.tx:
            state["confirmed"] = self.tx.base
        if self.sink:
            state["stored"] = len(self.sink._data)
        if state != self.last_state:
            publish(self.folder/"view.json", sign(self.store.key,["local-view/1",state]))
            self.last_state = state

    def flush(self, journal):
        n = self.node
        for e in n.observed:
            self.tally[e["direction"]+str(e["kind"])] += 1
            if e["direction"] == "tx" and e["kind"] == 5 and n.role == "A":
                self.last = e["peer"]
            journal.write(canonical(dict(e,ms=n.ms))+b"\n")
        n.observed.clear()

    def inbound(self, peer):
        n = self.node
        try:
            d = n.accept(peer)
        except Reject as err:
            if not n.observed or n.observed[-1]["direction"] != "rx":
                raise
            n.observed[-1]["decision"] = err.code
            self.tally["refused"] += 1
            return
        if d is not None:
            try:
                if d.frame.kind == 5:
                    self.data(d, IDS[peer])
                else:
                    self.receipt(d)
            except (ValueError, sqlite3.Error, OSError):
                self.halt()

    def serve(self, control, listener, log):
        n = self.node
        self.connect()
        self.flush(log)
        incoming = {port:port.other for port in n.ports.values()}
        reads = [control, *incoming] + ([listener] if listener else [])
        announce = inspect = 0
        ready = False
        while True:
            self.step()
            if n.ms >= announce:
                self.offer()
                announce = n.ms+1800
            self.flush(log)
            if n.ms >= inspect:
                self.snapshot()
                inspect = n.ms+140
                if not ready and (n.role in "RS" or len(self.last_state["paths"]) == 2):
                    send(control,{"active":n.role})
                    ready = True
            readable = select.select(reads,[],[],0.04)[0]
            if control in readable:
                if control.recv(1) in (b"",b"Q"):
                    return
                raise ValueError("unexpected control after launch")
            for ch in readable:
                self.step()
                if ch is listener:
                    with listener.accept()[0] as app:
                        self.one(ShortCall(app))
                else:
                    self.inbound(incoming[ch])
                self.flush(log)
            self.step()
            if self.tx and self.tx.pending and not self.store.failed:
                state = self.tx.state
                if not state["stopped"] and not state["cancelled"] and n.ms >= state["due"]:
                    try:
                        self.attempt(self.tx.pending)
                    except Reject as err:
                        if err.code != "NO_AUTHORIZED_ROUTE":
                            raise
                        self.tally["no_route"] += 1


def actor(fd):
    with ExitStack() as stack:
        ctrl = stack.enter_context(socket.socket(fileno=fd))
        config = read(ctrl)
        role, folder = config["role"], Path(config["directory"])
        folder.mkdir(mode=0o700)
        ws = folder/"peer"
        ws.mkdir(mode=0o700)
        links = {k:stack.enter_context(socket.socket(fileno=v)) for k,v in config["ports"].items()}
        listener = app = None
        if role in "AB":
            app = Ed25519PrivateKey.generate()
            with (folder/"client.key").open("xb") as f:
                f.write(app.private_bytes_raw())
            listener = stack.enter_context(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
            listener.bind(str(folder/"api"))
            listener.listen(4)
        identity = Identity(ws, role, public(app) if app else None, False)
        send(ctrl,dict(role=role, pin=public(identity.key), net=identity.registration()))
        cfg = read(ctrl)
        service = Running(identity,cfg["registry"],links,cfg["origin"],folder)
        stack.callback(service.close)
        log = stack.enter_context((folder/"events.jsonl").open("xb",buffering=0))
        service.serve(ctrl,listener,log)
