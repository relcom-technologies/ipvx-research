"""Adapt the frozen endpoint to the bounded assignment. Use trusted code only."""
from collections import Counter
from contextlib import closing
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
import sys
from types import SimpleNamespace


def check(ok, label):
    if not ok:
        raise ValueError(label)


if len(sys.argv) != 4:
    sys.exit("usage: reference.py PROJECT_ROOT CASES NEW_ANSWER")
root = Path(sys.argv[1]).resolve(strict=True)
sys.path[:0] = [str(root/"experiments/route-009"), str(root/"experiments/route-003")]
from gap import Flow, Outbox, Reject
from topology import NOW, PROFILE, connection, mac, path, payload, state, state_root
from bcp.core import Core
from bcp.journal import Journal
from bcp.wire import digest


class Selection(Flow):
    """Provide an abstract path decision only. No router or actual send."""
    available = False

    def _pick(self, at, size, avoid, up, now, clock_trusted):
        if not self.available:
            raise Reject("NO_AUTHORIZED_ROUTE")
        return SimpleNamespace(nodes=path(3, 1, self.core.local_nft))


def advance(core, op, rule):
    current = core.state.latest
    grants = dict(current.connections)
    if op == "D":
        grants[rule] = replace(grants[rule], status=2, version=2)
    root = state_root(current.nodes, current.edges, grants)
    old = current.checkpoint
    point = replace(old, number=old.number+1, block_hash=digest(old.block_hash+root), state_root=root)
    core.state = replace(core.state, latest=replace(current, connections=grants, checkpoint=point))


def trial(line):
    tokens = line.split()
    src, deadline = map(int, tokens[:2])
    reply = []
    with closing(Journal()) as db:
        core = Core(PROFILE, src, mac(src), state(), db)
        rule = connection(src, 3-src)
        flow = Selection(core, 3-src, (rule, 1))
        box = Outbox(flow)
        for t, op in zip(tokens[2::2], tokens[3::2], strict=True):
            at = int(t)
            flow.available = op == "R"
            ctx = dict(now=NOW+at//1_000_000, clock_trusted=op != "U", up={})
            if op in ("D", "H") and box.waiting is not None:
                advance(core, op, rule)
            if op == "C":
                reply.append("CANCEL" if box.cancel() else "EMPTY")
                continue
            try:
                if op in ("O", "B"):
                    k = 11 if op == "O" else 12
                    msg = bytes((i+32*src+k) % 256 for i in range(32))
                    result = box.offer(at, deadline, msg, payload(src, k), **ctx)
                else:
                    result = box.wake(at, **ctx)
            except Reject as err:
                if op == "B" and err.code == "POLICY_DENIED":
                    reply.append("BUSY")
                else:
                    reply.append({"EXPIRED": "EXPIRED", "POLICY_DENIED": "POLICY",
                                  "TIME_UNTRUSTED": "CLOCK"}[err.code])
            else:
                if result:
                    reply.append("SEND-"+(result.message+result.body).hex())
                else:
                    reply.append("WAIT" if box.waiting else "EMPTY")
        starts = [token for token in reply if token.startswith("SEND-")]
        rows = list(db.db.execute("SELECT message,plaintext FROM requests"))
        check(len(starts) == len(rows) == int(flow.pending is not None), "start count")
        check(not starts or starts[0] == "SEND-"+b"".join(rows[0]).hex(), "request contents")
    return " ".join(reply)


raw = Path(sys.argv[2]).read_bytes()
check(sha256(raw).hexdigest() == "dddf4c6dddb6c366a2ec5d049d72431f1862e5b7805513a6175795e4379aceb0", "cases")
answers = [trial(line) for line in raw.decode("ascii").splitlines()]
counts = Counter(x.split("-")[0] for line in answers for x in line.split())
encoded = ("\n".join(answers)+"\n").encode("ascii")
with Path(sys.argv[3]).open("xb") as f:
    f.write(encoded)
print(len(answers), sum(counts.values()), dict(counts))
print(sha256(encoded).hexdigest())
