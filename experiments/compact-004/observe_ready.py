"""Audit per-port FIFO order, signed setup records and the full-retry rule."""
from collections import Counter
from hashlib import sha256
from struct import pack, unpack

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from expand import need
from negotiate import DOMAIN, statement
from network import mac

TYPE = 0x88B6
HEADER = pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)


def envelope(sender, peer):
    return mac(peer)+mac(sender)+TYPE.to_bytes(2, "big")


def activated(mask, n):
    return mask[n-1] == "1"


def check_scope(mask, fault):
    need(type(mask) is str and len(mask)==4 and set(mask)<=set("01"), "support mask")
    need(fault == "none" or (mask == "1111" and fault in ("alter","ignore")), "READY fault")


class Audit:
    def __init__(self, src, mask, fault):
        check_scope(mask,fault)
        self.src, self.mask, self.fault = src, mask, fault
        self.lanes = {}
        self.seeds = {}

    def observe(self, i, a, b, ctx, raw, packed):
        key = ctx.identity
        self.lanes.setdefault(key, []).append(packed)
        if key not in self.seeds:
            need(not packed and ctx.kind in (5,6), "first packet compressed")
            self.seeds[key] = (a,b,ctx,statement(key,raw))

    def verify(self, actors, registrations, capture, tx, rx):
        need(len(self.seeds) == 12, "context total")
        by_phase = {}
        pending = {}
        expected = set()
        for key,(a,b,ctx,prefix) in self.seeds.items():
            height = int.from_bytes(ctx.static[:8],"big")
            via = max(a,b)
            order = (height,via)
            need(order in ((1,3),(1,4),(2,4)), "unexpected phase")
            path = (self.src,via,3-self.src,via,self.src)
            leg = ctx.hop + (2 if ctx.kind==6 else 0)
            group = by_phase.setdefault(order,{})
            need(leg not in group and path[leg:leg+2] == (a,b), "duplicate lane")
            group[leg] = key
            if activated(self.mask,b):
                expected.add(key)
            if activated(self.mask,a):
                pending.setdefault(a,set()).add(key.hex())
        need(len(capture) == 24+162*len(expected) and capture[:24]==HEADER, "READY capture size")
        seen, links = set(), Counter()
        prev = (0,0)
        for pos in range(24,len(capture),162):
            sec,us,n,orig = unpack("<IIII",capture[pos:pos+16])
            need(sec>0 and us<1000000 and (sec,us)>=prev and n==orig==146, "READY record")
            prev = sec,us
            raw = capture[pos+16:pos+162]
            key = raw[18:50]
            need(key in expected and key not in seen, "missing or duplicate READY")
            seen.add(key)
            a,b,_,prefix = self.seeds[key]
            need(raw[:82]==envelope(b,a)+prefix, "READY binding")
            pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(registrations[b-1][0]))
            altered = self.fault=="alter" and b>=3
            # Only the predeclared one-bit corruption can be undone for review.
            sig = raw[82:]
            if altered:
                try:
                    pub.verify(sig, DOMAIN+prefix)
                except InvalidSignature:
                    pass
                else:
                    raise ValueError("injected signature valid")
                sig = sig[:-1]+bytes([sig[-1]^1])
            pub.verify(sig, DOMAIN+prefix)
            links[b,a] += 1
        need(seen == expected, "READY coverage")
        for i in range(1,5):
            actor = actors[str(i)]
            if activated(self.mask,i):
                need(set(actor["readiness"])==pending[i] and actor["encoded_tx"]==tx[i]
                     and actor["encoded_rx"]==rx[i] and type(actor["cpu_us"]) is int
                     and actor["cpu_us"]>0, "actor telemetry")
            else:
                need("readiness" not in actor and "encoded_tx" not in actor
                     and "encoded_rx" not in actor and tx[i]==rx[i]==0, "legacy isolation")
        outcomes = Counter()
        for (height,via), group in by_phase.items():
            allow = (height,via) != (1,4)
            previous = None
            for index in range(4):
                key = group[index]
                a,b,_,_ = self.seeds[key]
                frames = self.lanes[key]
                before = len(frames)
                state = "baseline"
                if activated(self.mask,a):
                    row = actors[str(a)]["readiness"][key.hex()]
                    state = "waiting"
                    if activated(self.mask,b):
                        state = ("ignored" if self.fault=="ignore" and a==self.src else
                                 "rejected" if self.fault=="alter" and b>=3 else "accepted")
                    need(row["outcome"]==state and type(row["start"]) is int
                         and 0<=row["start"]<60000, "READY outcome")
                    if state == "waiting":
                        need(set(row)=={"outcome","start"}, "absent peer confirmation")
                    else:
                        need(set(row)=={"outcome","start","before","at"}
                             and type(row["at"]) is int and row["start"]<=row["at"]<row["start"]+1000
                             and type(row["before"]) is int and 1<=row["before"]<len(frames), "READY timing")
                        if state=="accepted":
                            before = row["before"]
                outcomes[state] += 1
                allow = allow and state=="accepted"
                need(previous is None or len(frames)<=len(previous), "upstream frame count")
                need(any(frames)==allow and all(short==(allow and i>=before and
                     (previous is None or previous[i])) for i,short in enumerate(frames)), "encoding order")
                previous = frames
        return dict(ready_frames=len(seen), ready_sha256=sha256(capture).hexdigest(),
                    ready_octets=146*len(seen), outcomes=dict(outcomes)), links
