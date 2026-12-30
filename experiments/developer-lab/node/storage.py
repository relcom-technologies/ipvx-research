"""Single-owner offline test profile with pinned public enrollment."""
from contextlib import closing
import hmac
import json
import os
from pathlib import Path
import sqlite3
import stat
import time

from ipc_api import canonical, check, decode_hex, public, sha
from local_node import tick
from local_service import Ed25519PrivateKey, Identity, POINT, digest, uint
from transfer import ACK, CHUNK, message_id, parse

ROLES = "ARSB"
DOMAIN = "ipvx-local/3"


def private(path, directory=False, links=1):
    st = path.lstat()
    check((stat.S_ISDIR(st.st_mode) if directory else
           stat.S_ISREG(st.st_mode) and st.st_nlink == links)
          and st.st_uid == os.geteuid()
          and stat.S_IMODE(st.st_mode) == (0o700 if directory else 0o600),
          "private local state")
    return path


def create(path, data):
    with path.open("xb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def clock():
    return dict(tick=tick(), wall=time.time_ns()//1_000_000)


def elapsed(origin):
    now = clock()
    age = now["tick"]-origin["tick"]
    delta = now["wall"]-origin["wall"]
    check(0 <= age < 1_798_000 and 0 <= delta < 1_798_000 and abs(age-delta) <= 3000,
          "expired or untrusted test clock")
    return age


def profile(home, pin):
    private(home,True)
    raw = private(home/"enrollment.json").read_bytes()
    check(sha(raw) == pin, "unrecognized profile")
    manifest = json.loads(raw)
    check(canonical(manifest) == raw and manifest["domain"] == DOMAIN and
          set(manifest["peers"]) == set(ROLES), "malformed enrollment")
    elapsed(manifest["origin"])
    return manifest


def tables(db):
    return {item[0] for item in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def check_root(root, role):
    private(root,True)
    state = private(root/"peer",True)
    for name in ("network.sqlite","local.sqlite"):
        path = private(state/name)
        check(path.stat().st_size > 0, "missing database")
        for extra in ("-journal","-wal","-shm"):
            candidate = path.with_name(name+extra)
            if os.path.lexists(candidate):
                private(candidate)
    if role == "B":
        delivery = private(state/"delivery",True)
        entries = {p.name for p in delivery.iterdir()}
        check(entries in (set(),{"receiving"},{"receiving","output"}), "unexpected delivery files")
        for name in entries:
            private(delivery/name,links=len(entries))
    return state


def prepare(root, role, first):
    if first:
        root.mkdir(mode=0o700)
        state = root/"peer"
        state.mkdir(mode=0o700)
    else:
        state = check_root(root,role)
    pin = None
    if role in "AB":
        app = root/"application.key"
        if first:
            create(app,os.urandom(32))
        pin = public(Ed25519PrivateKey.from_private_bytes(private(app).read_bytes()))
    store = Identity(state,role,pin,not first)
    info = dict(net=store.registration(), signer=public(store.key), application=pin,
                continuity=sha(b"node-002/cursor"+store.secret))
    check(not store.failed and not store.revoked, "local stop")
    if first:
        store.db.execute("CREATE TABLE seals(name TEXT PRIMARY KEY, payload BLOB, mac BLOB)")
    else:
        check(tables(store.db) == {"peer","notice","seals"} and
              store.db.execute("SELECT role FROM peer").fetchall() == [(role,)], "local schema")
        with closing(sqlite3.connect((state/"network.sqlite").as_uri()+"?mode=rw",uri=True)) as db:
            required = {"meta","requests","deliveries","receipts"}
            if store.tid is not None:
                check(role in "AB" and len(store.tid) == 16 and any(store.tid), "unknown transfer")
                required.add("stream")
            check(tables(db) == required and
                  db.execute("SELECT value FROM meta WHERE key='checkpoint'").fetchall() ==
                  [(POINT.encode(),)] and
                  not db.execute("SELECT 1 FROM meta WHERE key='conflict'").fetchone(), "journal")
    return store, info


def mark(store, name, data):
    return hmac.digest(store.secret, b"NODE-002/"+name.encode()+b"\x00"+store.scope+data,"sha256")


def write_mark(store, name, data):
    store.db.execute("INSERT OR REPLACE INTO seals VALUES(?,?,?)",(name,data,mark(store,name,data)))


def pinned(store, name):
    item = store.db.execute("SELECT payload,mac FROM seals WHERE name=?",(name,)).fetchone()
    check(item and hmac.compare_digest(item[1],mark(store,name,item[0])), "missing or changed "+name)
    return item[0]


def notice_state(store):
    rows = store.db.execute("SELECT tid,raw,consumed FROM notice WHERE id=1").fetchall()
    if not rows:
        return b"empty"
    (tid,raw,consumed), = rows
    kind, identity, *_ = parse(raw)
    check(kind == 1 and tid == identity and consumed in (0,1), "invalid notice")
    return tid+bytes([consumed])+digest(raw)


def binding(store, fingerprint):
    return mark(store,"binding",decode_hex(fingerprint,32))


def validate(service, fingerprint, first):
    store = service.store
    n = service.node
    journal = n.journal.db
    check(not service.authority() and not store.revoked and not store.failed, "unavailable role")
    expected = binding(store,fingerprint)
    if first:
        journal.execute("INSERT INTO meta VALUES('persistent_profile',?)",(expected,))
        write_mark(store,"notice",notice_state(store))
        write_mark(store,"queue",b"")
    check(journal.execute("SELECT value FROM meta WHERE key='persistent_profile'").fetchall()
          == [(expected,)],"different network journal")
    check(n.journal.saved_checkpoint() == POINT, "checkpoint")
    check(pinned(store,"notice") == notice_state(store), "notice rollback")
    source = pinned(store,"queue")
    if source:
        check(store.role == "A" and len(source) in range(17,4113) and source[:16] == store.tid
              and service.tx.meta == (store.tid,len(source)-16,digest(source[16:])), "queue binding")
    if store.role == "B":
        folder = store.path/"delivery"
        check(bool(service.sink) == bool(store.tid) == bool(list(folder.iterdir())),
              "missing receiver state")
        if service.sink:
            check(service.sink.manifest[0] == store.tid, "wrong receiver cursor")
    if service.tx:
        check(service.tx.meta[0] == store.tid, "wrong sender cursor")
    requests = {}
    for src,dst,msg,checksum,raw in journal.execute(
            "SELECT source,destination,message,request,plaintext FROM requests"):
        check(store.role == "A" and src == uint(1,32) and dst == uint(2,32)
              and msg == message_id(raw) and checksum == digest(raw), "request record")
        kind, tid, pos, size, whole, body = parse(raw)
        if kind == 2:
            check(service.tx and service.tx.meta == (tid,size,whole), "stream request")
            if source:
                check(body == source[pos+16:pos+16+CHUNK], "unrelated request")
            requests[msg] = ACK.pack(tid,pos)
        else:
            check(store.db.execute("SELECT raw FROM notice WHERE id=1").fetchone() == (raw,),
                  "notice request")
    for src,msg,phase,result,error in journal.execute(
            "SELECT source,message,phase,result,error FROM receipts"):
        check(store.role == "A" and src == uint(1,32) and msg in requests and
              phase == 2 and result == digest(requests[msg]) and error is None,"receipt witness")
    deliveries = journal.execute("SELECT source,message,request FROM deliveries").fetchall()
    check(not deliveries or store.role == "B" and all(x[0] == uint(1,32) for x in deliveries),
          "unexpected receiver")
    notice = store.db.execute("SELECT raw FROM notice WHERE id=1").fetchone()
    if store.role == "B":
        if notice:
            service.cursor.delivered(notice[0])
        # DurableReceiver._restore already verifies the delivery record of every
        # saved block. This profile rejects any unbound tail, including an
        # interrupted handoff from the BCP journal to the local receiver.
        count = int(bool(notice))
        if service.sink:
            check(not service.sink.pending, "unexpected out of order blocks")
            count += (len(service.sink._data)+CHUNK-1)//CHUNK
        check(len(deliveries) == count, "unbound delivery")
    elif notice:
        check(store.role == "A" and journal.execute(
              "SELECT plaintext FROM requests WHERE message=?",
              (message_id(notice[0]),)).fetchall() == [notice], "missing notice request")
    if service.tx and not service.tx.state["cancelled"] and not service.tx.state["stopped"]:
        service.tx.completion()
    service.queued = source[16:] or None
