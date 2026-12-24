"""Observe two endpoints while the sender owns its deadlines and retry decision."""
import json
import os
from pathlib import Path
import select
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_clock
from check_frames import unique
from fixture import BATCH, CHUNK, FILES, TOTAL, require
import outage
from outage_relay import StoppedRelay


class Observer:
    """After start, forward ACKs and one scheduled grant. Never tell the sender about loss."""

    def __init__(self):
        self.timing = dict(events=[], stopped=None, renewed=None)
        self.pending = bytearray()

    def now(self):
        return (time.monotonic_ns() - self.origin) // 1000

    def renew(self, pair):
        self.timing["renewed"] = self.now()
        grant = dict(op="grant", lane=1, until=6_700_000)
        require(pair.rx.request(now=self.now(), **grant) == {"granted": True}, "receiver grant")
        pair.transit.renew(1, self.now(), grant["until"])
        pair.tx.write(**grant)

    def event(self, pair):
        # The sender can emit accepted and its next batch in one pipe read.
        # Only the start barrier precedes this reader. No reply is pending at init.
        stream = pair.tx.process.stdout
        while (end := self.pending.find(b"\n")) < 0:
            require(len(self.pending) < 65536, "sender line limit")
            if self.timing["renewed"] is None:
                delay = 2_500_000 - self.now()
                if delay <= 0:
                    self.renew(pair)
                    continue
                if not select.select([stream], [], [], delay / 1_000_000)[0]:
                    continue
            data = os.read(stream.fileno(), 65536 - len(self.pending))
            require(data, "unexpected sender EOF")
            self.pending.extend(data)
        seen = self.now()
        event = json.loads(self.pending[:end].decode("utf-8"), object_pairs_hook=unique)
        del self.pending[:end+1]
        if event == {"done": True} and event["done"] is True:
            require(not self.pending, "sender output after done")
            return event
        require("seen" not in event and event["op"] in ("batch", "granted", "accepted"),
                "sender event")
        frames = event.pop("frames") if event["op"] == "batch" else None
        self.timing["events"].append(dict(event, seen=seen))
        if event["op"] == "batch":
            event["frames"] = frames
        return event

    def route(self, pair, capture, relay, lane, side, frame):
        before = capture.edges
        try:
            return capture.route(pair, lane, side, self.now(), frame)
        except ValueError as error:
            if type(error.__cause__) is not StoppedRelay:
                raise
            require(lane == 0 and self.timing["stopped"] is None, "unexpected relay stop")
            capture.confirm(pair, relay, side, before)
            self.timing["stopped"] = self.now()
            return None

    def start(self, pair):
        self.origin = time.monotonic_ns()
        pair.tx.write(op="start")

    def receive(self, pair, lane, frame):
        return pair.rx.request(op="data", lane=lane, now=self.now(), frames=[frame])

    def receiver_finished(self, pair):
        pair.rx.finish(self.now())

    def exchange(self, pair, capture, relay, source):
        first = frontier = compared = accepted = 0
        self.start(pair)
        for _ in range(13):
            event = self.event(pair)
            if "done" in event:
                require(first == TOTAL and accepted == 5, "incomplete transfer")
                self.timing["finished"] = self.now()
                pair.tx.exited()
                self.receiver_finished(pair)
                return accepted, compared
            if event["op"] == "granted":
                require(self.timing["renewed"] is not None, "unsolicited grant")
                continue
            if event["op"] == "accepted":
                first = min(first+BATCH, TOTAL)
                require(event["end"] == first and event["digest"] ==
                        (FILES[source][1] if first == TOTAL else ""), "sender receipt")
                accepted += 1
                continue
            lane, frames = event["lane"], event["frames"]
            end = min(first+BATCH, TOTAL)
            require(event["first"] == first and first < end
                    and len(frames) == (end-first+CHUNK-1)//CHUNK, "DATA batch")
            # Submit every frame, including the frame that will be held by the child.
            # The receiver must have stored each prefix before the next DATA enters.
            for pos, frame in zip(range(first, end, CHUNK), frames, strict=True):
                data = self.route(pair, capture, relay, lane, 0, frame)
                if data is None:
                    require(pos == 29_440 and frontier == pos, "unexpected partial batch")
                    break
                result = self.receive(pair, lane, data)
                cursor = min(pos+CHUNK, end)
                duplicate = pos < frontier
                if duplicate:
                    compared += cursor-pos
                frontier = max(frontier, cursor)
                require(result["p"] == cursor and result["f"] == frontier
                        and result["matches"] == int(duplicate), "receiver storage")
                ack = result["ack"]
                require(bool(ack) == (cursor == end), "ACK boundary")
                if ack:
                    response = self.route(pair, capture, relay, lane, 1, ack)
                    if response is not None:
                        pair.tx.write(op="ack", lane=lane, frame=response)
        raise ValueError("sender event limit")

    def audit(self, raw, source, fault, label):
        return check_clock.audit(raw, source, fault, label, self.timing)


def trial(tools, source, fault, directory, hop=None):
    return outage.run(tools, source, fault, directory, hop, Observer())
