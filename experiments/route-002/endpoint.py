"""Live route-cache expiry and BCP checks with a real outstanding application window."""
from collections import Counter
from pathlib import Path
import select
import socket
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent/"stack-004"))
from live import Live, main, signal
from boot_actor import Native
from boot_links import receive
from link_record import accept
from links import check, incoming
from network import R, S, LABELS, rule
from peer import Peer
from bcp.wire import Reject, digest, uint


def prefix_statement(head, receiver, identity, total, size, checksum):
    return (b"IPvX/ROUTE-002/prefix\0"+head+uint(receiver,32)+identity+
            uint(total,8)+uint(size,8)+checksum)


class Endpoint(Live):
    # This experiment has no failover or receipt loss. Keep both otherwise
    # authorized routes available and let the core expire them locally.
    packet = Peer.packet

    def process(self, peer, raw):
        info = Peer.receive(self, peer, dict(to=self.n, destination=raw[:6].hex(),
                                             mode="full", body=raw[14:].hex()))
        self.counts[info["disposition"] or info["action"]] += 1
        if info["out"]:
            self.send(info["out"])

    def refusal(self):
        try:
            self.packet(self.sender._chunk(self.sender.base))
        except Reject as err:
            check(err.code == "NO_AUTHORIZED_ROUTE", "wrong refusal")
            self.events["denied_us"] = self.elapsed()
            self.events["refusal"] = err.code
        else:
            raise ValueError("unexpected path")

    def advance(self):
        check(not self.advanced and not self.queue, "second update")
        before = self.current()
        bundle = accept(self.port, self.n, receive(self.control,self.n),
                        now=self.clock()["now"], trusted=True)
        self.install(bundle)
        head = self.current()
        check(head.height == 2 and head.predecessor == before.identity and
              self.core.state.packet.checkpoint.block_hash == before.identity, "continuity")
        self.advanced = True
        self.events["latest"] = head.identity.hex()
        self.events["applied_us"] = self.elapsed()
        c = self.core.state.latest.connections[rule(self.src,3-self.src)]
        self.revoked = c.status != 1
        if self.sender:
            check(len(self.sender.flight) == 8 and self.sender.base == 3584, "window not full")
            self.events["outstanding_at_update"] = len(self.sender.flight)
            if self.revoked:
                self.refusal()
        if self.n == R:
            check(len(self.pending) == 8 and self.received == 36, "window")
            for peer, raw in self.pending:
                try:
                    self.process(peer,raw)
                except Reject as err:
                    check(self.revoked and err.code == "POLICY_DENIED", "unexpected rejection")
                    self.counts["POLICY_DENIED"] += 1
                else:
                    check(not self.revoked, "revoked packet forwarded")
            self.pending.clear()
            self.events["processed_us"] = self.elapsed()
        signal("applied", digest=head.identity.hex())

    def route_tick(self):
        if self.n in LABELS and self.renew and self.round < 4 and self.ms >= (self.round+1)*1700:
            check(self.ms < (self.round+1)*1700+300, "late route refresh")
            for peer in self.links:
                self.send(self.announce(peer))
            self.round += 1
            self.events["origins_us"].append(self.elapsed())

    def send_tick(self):
        x = self.sender
        if x is None or x.complete or "refusal" in self.events:
            return
        if x.flight:
            check(self.ms < min(deadline for _,deadline in x.flight.values()), "receipt deadline")
            return
        index = len(self.events["batch_us"])
        if self.ms < index*650:
            return
        check(self.ms < index*650+150, "late batch")
        if not self.renew and index == 8:
            check(self.advanced and self.ms > 5000 and x.base == 4608, "expiry point")
            self.refusal()
            return
        records = x.poll(self.ms)
        check(len(records) == min(index+1, 8, (8193-x.base+127)//128), "batch")
        self.events["batch_us"].append(self.elapsed())
        for record in records:
            self.send(self.packet(record))

    def result_report(self):
        head = self.current()
        check(head.height == 2 and not self.queue and not self.pending, "unfinished update")
        size = 3584 if self.revoked else 8193 if self.renew else 4608
        if self.n in LABELS:
            if self.sender:
                check(self.sender.base == size and self.sender.complete == (size == 8193), "sender prefix")
                check(len(self.sender.flight) == (8 if self.revoked else 0), "unresolved requests")
                self.events["prefix"] = self.sender.base
            else:
                x = self.receiver
                check(len(x._data) == size and not x.pending and x.complete == (size == 8193), "receiver prefix")
                checksum = digest(x._data)
                identity,total,_ = x.manifest
                proof = prefix_statement(head.identity,self.n,identity,total,size,checksum)
                self.events.update(prefix=size, digest=checksum.hex(), signature=self.key.sign(proof).hex())
        return self.events

    def run(self, op, ms, **kwargs):
        if op != "go":
            return Native.run(self,op,ms,**kwargs)
        check(ms == 0 and not self.queue and set(kwargs) == {"origin","source","renew"}, "activation")
        self.origin, self.src, self.renew = kwargs["origin"], kwargs["source"], kwargs["renew"]
        self.revoked = self.advanced = False
        self.received = self.round = 0
        self.pending, self.excluded, self.counts = [], set(), Counter()
        self.events = dict(initial=self.current().identity.hex(), counts=self.counts, origins_us=[], batch_us=[])
        while True:
            handles = {sock: peer for peer, sock in self.ports.items()}
            ready = select.select([self.control,*handles], [], [], 0.01)[0]
            self.ms = self.elapsed()//1000
            check(0 <= self.ms < 10000, "deadline")
            if self.control in ready:
                self.advance()
                continue
            for sock in ready:
                peer = handles[sock]
                raw = incoming(sock,self.n,peer)
                check(not self.revoked, "traffic after withdrawal")
                self.current()
                if self.n == R and raw[20] == 5:
                    self.received += 1
                    if not self.advanced and self.received > 28:
                        # Hold exactly the next full window as untrusted bytes.
                        check(len(self.pending) < 8, "queue full")
                        self.pending.append((peer,raw))
                        if len(self.pending) == 8:
                            self.events["queued_us"] = self.elapsed()
                            signal("queued")
                        continue
                self.process(peer,raw)
            if not self.revoked:
                self.route_tick()
                self.send_tick()
            if self.ms >= (6000 if self.revoked else 6800 if not self.renew else 9000):
                return self.result_report()


if __name__ == "__main__":
    with socket.socket(fileno=int(sys.argv.pop(2))) as control:
        control.settimeout(3)
        main(lambda n, root, ports: Endpoint(n,root,ports,control))
