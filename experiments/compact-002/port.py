"""COMPACT-002 receive and transmit state for the isolated Python actor."""
from pathlib import Path
import socket
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent/"stack-007"))
from window_peer import WindowPeer, HEADER, S, main, check
from network import PROFILE
from compact import Context, MAGIC
from bcp.wire import decode


class CompactPeer(WindowPeer):
    def reset_ports(self):
        self.tx, self.rx, self.seen_after = {}, {}, 0
        self.evicted = None
        self.was_full = False

    def run(self, op, ms, **kwargs):
        if op != "go":
            return super().run(op, ms, **kwargs)
        mode = kwargs.pop("codec")
        check(mode in ("plain","compact","data","receipt"), "profile")
        self.enabled = mode != "plain"
        self.evict = {"data":5, "receipt":6}.get(mode)
        self.reset_ports()
        self.sent_short = self.got_short = 0
        start = time.process_time_ns()
        result = super().run(op, ms, **kwargs)
        result.update(cpu_us=(time.process_time_ns()-start)//1000,
                      encoded_tx=self.sent_short, encoded_rx=self.got_short)
        return result

    def refresh(self):
        done = super().refresh()
        self.reset_ports()
        return done

    def exclude(self, peer, reason):
        super().exclude(peer, reason)
        for table in (self.rx,self.tx):
            for key in list(table):
                if key[0] == peer:
                    del table[key]

    def repair_offset(self):
        return (self.recovery_chunks+16)*128

    def send_limit(self):
        if self.core.state.packet.checkpoint.number == 2 and self.sender.base <= self.repair_offset():
            return min(self.end, self.repair_offset()+128)
        return self.end

    def acknowledged(self):
        super().acknowledged()
        if self.sender.base == self.repair_offset()+128:
            self.events["guard_ack_us"] = self.elapsed()

    def packet(self, plain, *, response=None):
        ticket = super().packet(plain, response=response)
        if response is None and plain.startswith(b"IXT1"):
            pos = HEADER.unpack_from(plain)[5]
            attempt = self.sender.flight[pos][0]
            check(attempt in (1,2), "extra retry")
            ticket["retry"] = attempt == 2
            if pos == self.repair_offset():
                self.events["guard_retry_ms" if attempt == 2 else "guard_send_ms"] = self.ms
        return ticket

    def send(self, ticket):
        peer,raw = self.queue[ticket["ticket"]]
        if self.enabled and raw[20] in (5,6):
            frame = decode(raw[14:], PROFILE)
            ctx = Context.from_frame(frame)
            key = peer,ctx.identity
            force = ticket.get("retry",False) if self.sender else self.was_full
            if key in self.tx and not force:
                payload = self.tx[key].pack(raw[14:])
                self.queue[ticket["ticket"]] = peer,raw[:14]+payload
                self.sent_short += 1
            else:
                check(key in self.tx or len(self.tx)<64, "transmit contexts")
                self.tx[key] = ctx
        super().send(ticket)

    def incoming(self, peer):
        raw = super().incoming(peer)
        self.was_full = raw[14:18] != MAGIC
        if self.was_full:
            return raw
        check(self.enabled and 332 <= len(raw)-14 <= 1500, "IXC1 disabled or malformed")
        self.got_short += 1
        key = peer,raw[18:50]
        ctx = self.rx.get(key)
        if ctx is None:
            # Drop before decoding. The fixture accepts exactly the planned miss.
            check(self.n == S and key == self.evicted and "miss_us" not in self.events,
                  "unexpected unknown context")
            self.events["miss_us"] = self.elapsed()
            return None
        expanded = raw[:14]+ctx.expand(raw[14:])
        check(len(expanded) <= 1514, "expanded MTU")
        return expanded

    def admitted(self, peer, frame):
        if not self.enabled:
            return
        ctx = Context.from_frame(frame)
        key = peer,ctx.identity
        if self.was_full:
            check(key in self.rx or len(self.rx)<64, "receive contexts")
            self.rx[key] = ctx
            if self.evicted == key:
                check("miss_us" in self.events, "missing context loss")
                self.events["restored_us"] = self.elapsed()
                self.evicted = None
        if (self.n == S and self.core.state.packet.checkpoint.number == 2
                and frame.kind == self.evict):
            self.seen_after += 1
            if self.seen_after == 16:
                self.evicted = key
                del self.rx[key]
                self.events["evicted_us"] = self.elapsed()


if __name__ == "__main__":
    with socket.socket(fileno=int(sys.argv.pop(2))) as control:
        control.settimeout(3)
        main(lambda n, root, ports: CompactPeer(n, root, ports, control))
