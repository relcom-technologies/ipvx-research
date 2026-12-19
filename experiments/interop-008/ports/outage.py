"""Transfer a file while relay 7 stops with one authenticated frame in hand."""
from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from exercise import Pair, bounded
from fixture import BATCH, CASES, CHUNK, FILES, PACKET, PCAP, TOTAL, payload, require
from outage_relay import Outage, StoppedRelay
from check_outage import audit


class Capture:
    """Record each ingress before the next relay can process it or stop."""

    def __init__(self, stream, hop, clock=None):
        self.clock = clock
        self.stream, self.hop = stream, hop
        self.at = self.edges = 0
        self.last = None
        stream.write(PCAP)

    def receive(self, a, b, raw):
        incoming = self.hop(a, b, raw) if self.hop is not None else raw
        require(type(incoming) is bytes, "invalid ingress buffer")
        n = len(incoming)
        at = self.clock() if self.clock else self.at
        self.stream.write(PACKET.pack(*divmod(at, 1_000_000), n, n))
        self.stream.write(incoming)
        self.stream.flush()
        self.edges += 1
        self.last = incoming
        return incoming

    def route(self, pair, lane, side, at, frame):
        self.at = at
        before = self.edges
        edges = pair.transit.route(lane, side, at, bytes.fromhex(frame))
        require(self.edges-before == len(edges) == 7 and edges[-1] is self.last,
                "incomplete path")
        return edges[-1].hex()

    def interrupt(self, pair, outage, side, at, frame):
        """Only the prescribed DATA or ACK may terminate at the failed relay."""
        require(outage.report is None, "previous outage")
        before = self.edges
        try:
            self.route(pair, 0, side, at, frame)
        except ValueError as error:
            if type(error.__cause__) is not StoppedRelay:
                raise
        else:
            raise ValueError("frame crossed the stopped relay")
        self.confirm(pair, outage, side, before)

    def confirm(self, pair, outage, side, before):
        nodes = pair.paths[0]["nodes"]
        count = (nodes[::-1] if side else nodes).index(7)
        offset = TOTAL if side else 29440
        require(self.edges-before == count and self.last[5] == 7
                and self.last[18] == side+1 and self.last[19] == count-1
                and int.from_bytes(self.last[62:70], "big") == offset, "unexpected final ingress")
        expected = dict(node=7, signal=9, side=side, offset=offset,
                        ingress_hop=count-1, input_sha256=sha256(self.last).hexdigest())
        require(outage.report == expected, "relay exit or held frame mismatch")


def exchange(pair, capture, outage, source, fault):
    first, at, lane, accepted, compared = 0, 1000, 0, 0, 0
    cut = 20480 if fault == "prefix7" else 40960
    while first < TOTAL:
        end = min(first+BATCH, TOTAL)
        loss = first == cut and lane == 0
        partial = loss and fault == "prefix7"
        retry = first == cut and lane == 1
        batch = pair.tx.request(op="send", now=at)
        frames = batch["frames"]
        require(batch["lane"] == lane and len(frames) == (end-first+CHUNK-1)//CHUNK,
                "DATA batch")
        # In prefix7 the receiver must have stored the prefix before DATA 24
        # enters the failed relay. The eighth frame still takes the real path.
        delivered = [capture.route(pair, lane, 0, at, frame)
                     for frame in (frames[:-1] if partial else frames)]
        response = pair.deliver(lane, at, delivered)
        cursor = 29440 if partial else end
        duplicates = (7 if fault == "prefix7" else 1) if retry else 0
        require(response["p"] == response["f"] == cursor and response["matches"] == duplicates,
                "receiver cursor or comparison")
        if retry:
            compared = min(duplicates*CHUNK, end-first)
        ack = response["ack"]
        if partial:
            require(ack == "", "premature prefix ACK")
            capture.interrupt(pair, outage, 0, at, frames[-1])
        elif loss:
            require(ack, "missing final ACK")
            capture.interrupt(pair, outage, 1, at+1, ack)
            pair.renew()
        if loss:
            at += 1_000_000 if partial else 5_000_000
            require(pair.tx.request(op="timeout", now=at) == {"lane": 1}, "timeout")
            lane = 1
            continue
        reverse = capture.route(pair, lane, 1, at+1, ack)
        receipt = pair.tx.request(op="ack", lane=lane, now=at+1, frame=reverse)
        want = FILES[source][1] if end == TOTAL else ""
        require(receipt == dict(end=end, digest=want), "sender did not accept the receiver ACK")
        first, at, accepted = end, at+1000, accepted+1
    require(lane == 1 and accepted == 5, "incomplete trial")
    pair.tx.finish(at)
    pair.rx.finish(at)
    return accepted, compared


def trial(tools, source, fault, directory, hop=None):
    return run(tools, source, fault, directory, hop, None)


def run(tools, source, fault, directory, hop, observer):
    """Keep the interruption, evidence handling and file checks common to both clocks."""
    require((source, fault) in CASES, "unknown scenario")
    label = os.urandom(16)
    with (directory/"attempts.jsonl").open("a") as log:
        print(json.dumps(dict(sender=source, fault=fault, label=label.hex())), file=log)
    partial = directory/f"{source}-{fault}.partial"
    outage = Outage(fault)
    with tempfile.TemporaryDirectory() as work:
        with partial.open("xb") as stream, bounded(), ExitStack() as children:
            clock = observer.now if observer else None
            capture = Capture(stream, hop, clock)
            pair = Pair(tools, work, source, label, children, hop=capture.receive, outage=outage,
                        auto=observer is not None, clock=clock)
            if observer:
                acks, compared = observer.exchange(pair, capture, outage, source)
            else:
                acks, compared = exchange(pair, capture, outage, source, fault)
        file = pair.rx_dir/"received"
        require(not any(pair.tx_dir.iterdir()) and list(pair.rx_dir.iterdir()) == [file],
                "unexpected endpoint files")
        with file.open("rb") as stream:
            data = stream.read(TOTAL+1)
        require(data == payload(source), "reopened file content")
    replay = observer.audit if observer else audit
    trace = replay(partial.read_bytes(), source, fault, label)
    result = dict(sender=source, fault=fault, label=label.hex(), accepted_acks=acks,
                  compared_bytes=compared, file_sha256=sha256(data).hexdigest(),
                  trace=trace, outage=outage.report)
    if observer:
        result["timing"] = observer.timing
    partial.rename(directory/f"{source}-{fault}.pcap")
    return result
