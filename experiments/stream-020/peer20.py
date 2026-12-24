"""STREAM-020 Python endpoint on the two prebound IXO3 paths."""
import json
import os
from pathlib import Path
import resource
import socket
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent/"stream-003"))
from endpoint import (BATCH, CHUNK, FILE, Endpoint, Lane, OpaqueReceiver, messages,
                      octets, require, source_batch, source_digest)

WIDTH = 32
GROUP = WIDTH * BATCH
SHORT, LARGE = 706_561, 1_000_000_000


def captures(total):
    if total == SHORT:
        return set(range(0, total, BATCH))
    cut = total//2//GROUP*GROUP
    return {0, cut-BATCH, cut, cut+GROUP-BATCH, cut+GROUP, (total-1)//BATCH*BATCH}


def lanes_for(config):
    fields = {"Profile", "Node", "Source", "Total", "Origin", "Hash", "Lanes"}
    if config.get("Source") == 2:
        fields.add("Seed")
    require(config.keys() == fields and config["Profile"] == "STREAM-020")
    require(all(type(config[k]) is int for k in ("Node", "Source", "Total", "Origin")))
    require(config["Node"] == 2 and config["Source"] in (1, 2)
            and config["Total"] in (SHORT, LARGE) and config["Origin"] >= 0)
    items = config["Lanes"]
    require(len(items) == 2 and all(type(x["ID"]) is int and x["ID"] == i
                                    for i, x in enumerate(items)))
    require(len({x["Context"] for x in items}) == 2)
    require(len({x[k] for x in items for k in ("Data", "Ack")}) == 4)
    lanes = [Lane(item, config["Source"], 2) for item in items]
    require(lanes[0].fd != lanes[1].fd)
    return lanes


class GroupReceiver(OpaqueReceiver):
    """The replay cursor may trail the stored prefix by at most one group."""

    def accept(self, lane, us, first, position, data):
        require(not self.verified)
        if lane != self.lane:
            require(self.lane == 0 and lane == 1 and position == first)
            # At a group boundary either the previous group's ACKs or the
            # first DATA of the next group may be missing. Final ACKs never retry.
            require(first % GROUP == 0 and first + GROUP < self.total
                    and first <= self.frontier <= first + GROUP)
            self.events = dict(switch_us=us, frontier=self.frontier, first=first)
            self.lane, self.first, self.position = lane, first, first
        return super().accept(lane, us, first, position, data)


class Peer(Endpoint):
    def __init__(self, config, controls):
        self.lanes = lanes_for(config)
        self.node = config["Node"]
        self.total, self.origin = config["Total"], config["Origin"]
        self.digest = octets(config["Hash"], 32)
        self.controls = controls
        if self.node == config["Source"]:
            self.seed = octets(config["Seed"], 16)
            self.groups = []
        else:
            self.initial_wait = 12
        self.samples, self.events = [], {}
        self.duplicates = 0
        self.capture = captures(self.total)
        for lane in self.lanes:
            lane.sock = socket.socket(fileno=lane.fd)
            require(lane.sock.family == socket.AF_PACKET and lane.sock.type == socket.SOCK_RAW)
            lane.sock.setblocking(False)

    def receive(self, deadline):
        packet = super().receive(deadline)
        require(len(self.samples) <= 1024)
        return packet

    def send_group(self, lane, first, end, pages, start, deadline):
        count = 0
        for batch, data in zip(range(first, end, BATCH), pages, strict=True):
            for i in range(0, len(data), CHUNK):
                self.send(lane, batch, batch+i, data[i:i+CHUNK], deadline=deadline)
                count += 1
                if count % 16 == 0 and batch+i+CHUNK < end:
                    wait = start + (count//16)*500 - self.now()
                    if wait > 0:
                        time.sleep(wait/1_000_000)
        sent = self.now()
        require(start <= sent < min(deadline, self.lanes[lane].until))
        return sent

    def acknowledgements(self, lane, first, end, sent, deadline):
        first_ack, last_ack = 0, sent
        for batch in range(first, end, BATCH):
            packet = self.receive(deadline)
            if packet is None:
                # A partially confirmed group cannot be sent again.
                require(batch == first)
                return 0, 0
            index, _, offset, position, body = packet
            stop = min(batch+BATCH, self.total)
            require((index, offset, position) == (lane, batch, stop))
            require(body == (self.digest if stop == self.total else b""))
            accepted = self.now()
            require(last_ack <= accepted < min(deadline, self.lanes[lane].until))
            if batch == first:
                first_ack = accepted
            last_ack = accepted
        return first_ack, last_ack

    def transmit(self):
        lane = 0
        for first in range(0, self.total, GROUP):
            end = min(first+GROUP, self.total)
            start = self.now()
            deadline = start + (5_000_000 if end == self.total else 1_000_000)
            pages = tuple(source_batch(self.total, batch, self.seed)
                          for batch in range(first, end, BATCH))
            while True:
                sent = self.send_group(lane, first, end, pages, start, deadline)
                ack, last = self.acknowledgements(lane, first, end, sent, deadline)
                self.groups.append([lane, first, end, start, sent, ack, last])
                if ack:
                    if self.events.get("offset") == first:
                        self.events["recovered"] = ack
                    break
                require(lane == 0 and end < self.total)
                retry = self.now()
                require(deadline <= retry < min(start+2_000_000, self.lanes[1].until))
                self.events = dict(attempt=start, offset=first, retry=retry)
                deadline = start + 2_000_000
                lane, start = 1, retry

    def store(self, file):
        state = GroupReceiver(file, self.total, self.digest)
        while not state.verified:
            packet = self.receive(self.now()+7_000_000)
            require(packet is not None)
            lane, us, first, position, data = packet
            body = state.accept(lane, us, first, position, data)
            if body is not None:
                self.send(lane, first, state.position, body)
        self.events = state.events
        self.duplicates = state.duplicates

    def run(self, source):
        if self.node == source:
            require(source_digest(self.total, self.seed) == self.digest)
            self.start()
            self.transmit()
            status = "sent"
        else:
            with open(FILE, "x+b", opener=lambda path, flags: os.open(path, flags, 0o600)) as file:
                self.start()
                self.store(file)
            status = "received"
        end_us = self.now()
        usage = resource.getrusage(resource.RUSAGE_SELF)
        report = dict(node=self.node, status=status, start_us=self.start_us, end_us=end_us,
                      user_us=int(usage.ru_utime * 1e6), system_us=int(usage.ru_stime * 1e6),
                      rss_kib=usage.ru_maxrss, digest=self.digest.hex(), bytes=self.total,
                      duplicates=self.duplicates, events=self.events,
                      ports=[lane.report() for lane in self.lanes], samples=self.samples)
        if self.node == source:
            report["groups"] = self.groups
        for lane in self.lanes:
            lane.sock.close()
        with open(f"/tmp/node-{self.node}.json", "x", encoding="utf-8") as file:
            json.dump(report, file, separators=(",", ":"))
        print(status, flush=True)


def main():
    require(os.getuid() == 0)
    with open("/proc/self/status", encoding="ascii") as status:
        fields = dict(line.split(":", 1) for line in status if ":" in line)
    require(all(int(fields[k], 16) == 0 for k in ("CapEff", "CapPrm", "CapInh")))
    require(int(fields["NoNewPrivs"]) == 1)
    controls = messages()
    while not (initial := next(controls)):
        pass
    config, = initial
    Peer(config, controls).run(config["Source"])


if __name__ == "__main__":
    main()
