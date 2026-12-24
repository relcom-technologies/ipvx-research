"""Verify one sealed-file receiver transcript without starting a peer."""
from hashlib import sha256, shake_256
import json
from pathlib import Path
import sys

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent/"interop-008"/"ports"), str(HERE.parent/"stream-003")]
from fixture import BATCH, CHUNK, GRANT, fixtures, require
from endpoint import ACK, DATA, Direction, octets


SIZE = 43_520
FIRST = 40_960
BODY = shake_256(b"IPvX STREAM-008 two-chunk test").digest(SIZE)
DIGEST = sha256(BODY).digest()
SLACK = 150_000
FRAGMENT = '{"op":"data","lane":1,"frames":['
MAX_BYTES = 512 * 1024


def unique(pairs):
    result = dict(pairs)
    require(len(pairs) == len(result), "duplicate key")
    return result


def read(path):
    path = Path(path)
    require(path.is_file() and not path.is_symlink(), "expected a regular file")
    with path.open("rb") as stream:
        raw = stream.read(MAX_BYTES+1)
    require(0 < len(raw) <= MAX_BYTES, "record size")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    except RecursionError as exc:
        raise ValueError("JSON nesting") from exc


def exact(message, **expected):
    # All fields here are scalars. In Python, True == 1 and False == 0.
    require(type(message) is dict and message.keys() == expected.keys() and
            all(type(message[k]) is type(v) and message[k] == v for k, v in expected.items()),
            "unexpected reply or command")


class Ledger:
    """Bound the unknown receiver clock origin with the whole transcript."""

    def __init__(self, events):
        require(type(events) is list and len(events) <= 78, "event count")
        self.events = iter(events)
        self.at = self.seen = self.lower = 0
        self.upper = SLACK+1

    def take(self, kind):
        event = next(self.events, None)
        require(type(event) is list and len(event) == 3 and event[0] == kind, "event order")
        _, seen, payload = event
        require(type(seen) is int and self.seen <= seen <= 12_000_000, "observer time")
        self.seen = seen
        if kind == "fragment":
            require(payload == FRAGMENT, "unfinished command")
        else:
            require(type(payload) is dict, "message type")
        return payload

    def reply(self, *, command=False):
        before = self.seen
        payload = self.take("out")
        at = payload.get("at")
        require(type(at) is int and self.at <= at and 0 <= self.seen-at <= SLACK,
                "receiver time")
        self.at = at
        # The receiver starts after the observer. Allow one microsecond
        # for rounding. A later fast reply can invalidate an earlier pair.
        self.upper = min(self.upper, self.seen-at+1)
        if command:
            self.lower = max(self.lower, before-at)
        require(self.lower <= self.upper, "reply before command")
        return payload

    def finish(self, partial, exit_us):
        exact(self.take("out"), **({"error": "STOP"} if partial else {"done": True}))
        require(not list(self.events), "trailing event")
        require(type(exit_us) is int and self.seen <= exit_us <= min(self.seen+SLACK, 12_000_000),
                "exit time")


class LastLink:
    def __init__(self, path, keys):
        peer, node = path["nodes"][-2:]
        self.data = Direction(peer, node, DATA, 6, path["context"], path["forward"][-1],
                              AESGCM(keys["data"]))
        self.ack = Direction(node, peer, ACK, 0, path["context"], path["reverse"][-1],
                             AESGCM(keys["ack"]))
        self.nonces = set()

    def check(self, direction, text, first, position, plain):
        # The nonce was chosen when the endpoint sealed the frame.
        # Authenticate the original bytes with the public per-lane keys.
        raw = octets(text, 138+len(plain))
        try:
            actual = direction.unseal(SIZE, raw)
        except InvalidTag as exc:
            raise ValueError("payload authentication") from exc
        require(actual == (first, position, plain), "unexpected record contents")
        pair = direction.kind, raw[78:90]
        require(pair not in self.nonces, "nonce reuse")
        self.nonces.add(pair)
        direction.record(raw)

    def transfer(self, ledger, lane, pos, *, target=0):
        cmd = ledger.take("in")
        require(cmd.keys() == {"op", "lane", "frames"} and cmd["op"] == "data"
                and type(cmd["lane"]) is int and cmd["lane"] == lane
                and type(cmd["frames"]) is list and len(cmd["frames"]) == 1, "DATA command")
        if lane:
            require(target <= ledger.seen <= target+SLACK, "retry dispatch")
        first, end = pos//BATCH*BATCH, pos+CHUNK
        self.check(self.data, cmd["frames"][0], first, pos, BODY[pos:end])
        out = ledger.reply(command=True)
        ack = ""
        if end == min(first+BATCH, SIZE):
            ack = out.get("ack")
            self.check(self.ack, ack, first, end, DIGEST if end == SIZE else b"")
        exact(out, op="data", lane=lane, at=ledger.at, p=end, f=SIZE if lane else end,
              matches=lane, ack=ack)


def audit(row):
    require(type(row) is dict and set(row) ==
            set("schema receiver case label events exit exit_us size sha256".split()), "trial fields")
    receiver, case = row["receiver"], row["case"]
    require(row["schema"] == "STREAM-011/trial/1" and receiver in ("go", "python")
            and case in ("retry", "quiet", "grant", "partial"), "trial identity")
    partial = case == "partial"
    require(type(row["exit"]) is int and row["exit"] == int(partial), "exit status")
    require(type(row["size"]) is int and row["size"] == SIZE and row["sha256"] == DIGEST.hex(),
            "reopened file")
    source = "python" if receiver == "go" else "go"
    paths, keys = fixtures(source, octets(row["label"], 16))
    primary, alternate = [LastLink(p, k) for p, k in zip(paths, keys, strict=True)]

    ledger = Ledger(row["events"])
    exact(ledger.take("in"), op="start")
    require(ledger.seen == 0, "observer origin")
    for pos in range(0, SIZE, CHUNK):
        primary.transfer(ledger, 0, pos)
        require(ledger.at < GRANT, "primary deadline")
    sealed = ledger.reply()
    anchor, seen = ledger.at, ledger.seen
    limit = anchor+7_000_000
    exact(sealed, op="sealed", at=anchor, limit=limit)
    require(anchor < 200_000, "late primary completion")

    deadline = GRANT
    if case != "grant":
        deadline = 6_700_000 if partial else 7_500_000
        exact(ledger.take("in"), op="grant", lane=1, until=deadline)
        require(3_200_000 <= ledger.seen <= 3_200_000+SLACK, "renewal dispatch")
        granted = ledger.reply(command=True)
        exact(granted, op="granted", at=ledger.at, lane=1, until=deadline)
        require(ledger.at < GRANT < deadline <= ledger.at+4_500_000, "renewal deadline")

    cutoff = min(limit, deadline)
    if case == "retry" or partial:
        for index in range(1 if partial else 2):
            alternate.transfer(ledger, 1, FIRST+index*CHUNK, target=seen+6_200_000+200_000*index)
            require(anchor+6_000_000 < ledger.at < cutoff, "retry deadline")
        if partial:
            previous = ledger.seen
            ledger.take("fragment")
            require(ledger.seen <= previous+SLACK and ledger.seen < deadline, "fragment time")

    previous = ledger.at
    closed = ledger.reply()
    if case == "retry":
        reason = "retry"
        require(ledger.at <= previous+SLACK and ledger.at < cutoff, "retry close")
    else:
        reason = "limit" if limit <= deadline else "grant"
        require(cutoff <= ledger.at <= cutoff+SLACK, "expiry time")
    exact(closed, op="closed", at=ledger.at, reason=reason, partial=partial)
    ledger.finish(partial, row["exit_us"])
    return dict(receiver=receiver, case=case, anchor_us=anchor, cutoff_us=cutoff,
                closed_us=ledger.at, reason=reason, partial=partial,
                recovery_us=ledger.at-anchor if case == "retry" else None,
                data_frames=primary.data.frames+alternate.data.frames,
                ack_frames=primary.ack.frames+alternate.ack.frames)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: audit11.py FILE")
    try:
        print(json.dumps(audit(read(sys.argv[1])), sort_keys=True))
    except (OSError, ValueError) as error:
        sys.exit(f"invalid STREAM-011 record: {error}")
