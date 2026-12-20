"""Replay local sender cases against the INTEROP-008 Python and Go workers."""
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

EXPERIMENTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(EXPERIMENTS / "stream-003"))
sys.path.insert(0, str(EXPERIMENTS / "interop-008" / "ports"))
from endpoint import ACK, DATA, Direction
from exercise import bounded, build, worker
from fixture import BATCH, CHUNK, FILES, TOTAL, config, fixtures, payload, require


FIELDS = {"send": set(), "timeout": set(), "finish": set(), "grant": {"lane", "until"},
          "ack": {"lane", "first", "end", "digest"}}
SEED, DIGEST = FILES["python"]
CONTENT = payload("python")


def unique(pairs):
    value = dict(pairs)
    require(len(value) == len(pairs), "duplicate field")
    return value


def cases(raw):
    """Check the input format only. Timing and admissibility belong to the sender."""
    doc = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    require(doc.keys() == {"schema", "total", "sha256", "cases"}
            and type(doc["schema"]) is int and doc["schema"] == 1
            and type(doc["total"]) is int and doc["total"] == TOTAL
            and doc["sha256"] == DIGEST, "wrong fixture")
    require(type(doc["cases"]) is list and doc["cases"], "empty case set")
    seen = set()
    for case in doc["cases"]:
        require(case.keys() == {"id", "events"} and type(case["id"]) is int
                and case["id"] not in seen, "case identifier")
        seen.add(case["id"])
        events = case["events"]
        require(type(events) is list and events and events[-1]["op"] == "finish", "case end")
        for event in events:
            op = event["op"]
            require(op in FIELDS and event.keys() == {"op", "now"} | FIELDS[op], "event")
            for name in event.keys() - {"op", "digest"}:
                require(type(event[name]) is int and 0 <= event[name] < 200_000_000, name)
            if "lane" in event:
                require(event["lane"] in (0, 1), "lane")
            if op == "ack":
                first, end, digest = event["first"], event["end"], event["digest"]
                require(first in range(0, TOTAL, BATCH) and end == min(first+BATCH, TOTAL),
                        "ACK boundary")
                require(len(digest) == (64 if end == TOTAL else 0)
                        and bytes.fromhex(digest).hex() == digest, "ACK digest format")
    return doc["cases"]


class Edge:
    """Observe DATA and issue synthetic ACKs on the sender's adjacent link."""

    def __init__(self, path, keys):
        source, peer = path["nodes"][:2]
        self.data = Direction(source, peer, DATA, 0, path["context"], path["forward"][0],
                              AESGCM(keys["data"]))
        self.ack = Direction(peer, source, ACK, 6, path["context"], path["reverse"][0],
                             AESGCM(keys["ack"]))

    def receipt(self, event):
        # Seal exactly the supplied batch and digest, even for an unexpected ACK.
        raw = self.ack.seal(TOTAL, event["first"], event["end"], bytes.fromhex(event["digest"]))
        self.ack.record(raw)
        return dict(op="ack", now=event["now"], lane=event["lane"], frame=raw.hex())

    def offsets(self, frames, confirmed):
        expected = range(confirmed, min(confirmed+BATCH, TOTAL), CHUNK)
        require(type(frames) is list and expected and len(frames) == len(expected), "DATA count")
        offsets = []
        for frame, position in zip(frames, expected, strict=True):
            raw = bytes.fromhex(frame)
            first, offset, body = self.data.unseal(TOTAL, raw)
            require((first, offset) == (confirmed, position)
                    and body == CONTENT[position:position+CHUNK], "DATA range or content")
            self.data.record(raw)
            offsets.append(offset)
        return offsets


def replay(tx, edges, events):
    lane = confirmed = 0
    steps = []
    for event in events:
        op = event["op"]
        command = edges[event["lane"]].receipt(event) if op == "ack" else event
        reply = tx.request(**command)
        offsets = []
        if reply == {"error": "STOP"}:
            # A crash, signal, missing response or extra output invalidates the run.
            require(tx.process.wait(timeout=5) == 1 and not tx.process.stdout.read(1),
                    "invalid STOP exit")
            while len(steps) < len(events):
                steps.append(dict(code="STOP", lane=lane, confirmed=confirmed, offsets=[]))
            break
        if op == "send":
            require(reply.keys() == {"lane", "frames"} and type(reply["lane"]) is int
                    and reply["lane"] == lane, "SEND reply")
            offsets = edges[lane].offsets(reply["frames"], confirmed)
            code = "SEND"
        elif op == "ack":
            require(reply == dict(end=event["end"], digest=event["digest"])
                    and type(reply["end"]) is int, "ACK reply")
            confirmed = reply["end"]
            code = "ACK"
        elif op == "timeout":
            require(reply == {"lane": 1} and type(reply["lane"]) is int, "SWITCH reply")
            lane = reply["lane"]
            code = "SWITCH"
        elif op == "grant":
            require(reply == {"granted": True} and reply["granted"] is True, "GRANT reply")
            code = "GRANT"
        else:
            require(reply == {"done": True} and reply["done"] is True
                    and len(steps)+1 == len(events), "DONE reply")
            require(tx.process.wait(timeout=5) == 0 and not tx.process.stdout.read(1),
                    "invalid DONE exit")
            code = "DONE"
        steps.append(dict(code=code, lane=lane, confirmed=confirmed, offsets=offsets))
    return steps


def run_case(go, source, case):
    paths, keys = fixtures(source, os.urandom(16))
    setup = config(source, True, paths, keys)
    setup.update(seed=SEED, sha256=DIGEST)
    edges = [Edge(path, end) for path, end in zip(paths, keys, strict=True)]
    with TemporaryDirectory() as work, bounded(), worker(go, work, source, True, setup) as tx:
        return dict(id=case["id"], steps=replay(tx, edges, case["events"]))


def answer(source, raw):
    inputs = cases(raw)
    with TemporaryDirectory() as build_dir:
        go, _ = build(Path(build_dir))
        answers = [run_case(go, source, case) for case in inputs]
    return dict(cases_sha256=sha256(raw).hexdigest(), answers=answers)


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in FILES:
        sys.exit("usage: ports.py go|python CASES.json")
    print(json.dumps(answer(sys.argv[1], Path(sys.argv[2]).read_bytes()), separators=(",", ":")))
