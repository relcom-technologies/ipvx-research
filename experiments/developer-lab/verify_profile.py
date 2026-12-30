from contextlib import closing
import hashlib, json, sqlite3, struct, time
ROLES = "ARSB"


def need(ok, what):
    if not ok:
        raise ValueError(what)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def message(raw):
    return digest(b"IPvX/STREAM-001\0"+raw)


def identifiers(tid, data, kind):
    head = struct.Struct(">4sBBH16sQQ32s")
    step = 128 if kind == 2 else len(data)
    for pos in range(0,len(data),step):
        body = data[pos:pos+step]
        yield message(head.pack(b"IXT1",kind,0,len(body),bytes.fromhex(tid),pos,
                                len(data),hashlib.sha256(data).digest())+body)


def wait(probe, timeout=9):
    end = time.monotonic()+timeout
    while time.monotonic() < end:
        found = probe()
        if found:
            return found
        time.sleep(.025)
    raise TimeoutError("service progress")


def sql(path, statement, params=(), *, modify=False):
    mode = "rw" if modify else "ro"
    with closing(sqlite3.connect(path.as_uri()+"?mode="+mode, uri=True)) as db:
        with db:
            return db.execute(statement,params).fetchall()


def cursor(file):
    row, = sql(file,"SELECT payload FROM stream")
    return json.loads(row[0])


def events(work, saved=None):
    rows = []
    for r in ROLES:
        blob = saved[r].read() if saved else (work/r/"events.jsonl").read_bytes()
        for line in blob.splitlines():
            item = json.loads(line)
            need(item["role"] == r,"log role")
            rows.append(item)
    return rows


def select(rows, role="A", direction="tx", kind=5):
    return [e for e in rows if (e["role"],e["direction"],e["kind"]) == (role,direction,kind)]


