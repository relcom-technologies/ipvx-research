"""Recover full candidate frames from tap bytes. No admission here."""
from collections import Counter
from hashlib import sha256
from struct import pack, unpack

from network import PROFILE, R, S
from compact import Context, MAGIC
from bcp.wire import decode_ethernet

MODES = ("plain","compact","data","receipt")
EXTRA = dict(plain=0, compact=0, data=1, receipt=3)


def need(ok, message):
    if not ok:
        raise ValueError(message)


def canonical(source, output, mode, size, src, *, observe=None):
    """Retain the tap's contexts even when an actor forgets its own."""
    need(mode in MODES and size in (8193,1000000) and src in (1,2), "capture profile")
    split,total = (196,307) if size == 8193 else (15748,31383)
    cache = {}
    hellos, answers = {}, {}
    kinds, tx, rx, lane = Counter(), Counter(), Counter(), Counter()
    sizes, links, short = Counter(), Counter(), Counter()
    header = source.read(24)
    need(header == pack("<IHHIIII",0xa1b2c3d4,2,4,0,0,65535,1), "PCAP header")
    output.write(header)
    digest = sha256(header)
    previous = (0,0)
    for i in range(total+EXTRA[mode]):
        if i == split:
            cache.clear()
            lane.clear()
        fields = source.read(16)
        need(len(fields)==16, "missing record")
        sec,micros,n,original = unpack("<IIII",fields)
        need(sec > 0 and micros < 1000000 and previous <= (sec,micros)
             and 60 <= n == original <= 1514, "capture fields")
        previous = sec,micros
        raw = source.read(n)
        need(len(raw)==n, "truncated frame")
        a,b = raw[11],raw[5]
        packed = raw[14:18] == MAGIC
        sizes["compact" if packed else "full"] += n-14
        if packed:
            key = raw[:12],raw[18:50]
            need(key in cache, "missing tap context")
            raw = raw[:14]+cache[key].expand(raw[14:])
            need(len(raw) <= 1514, "expanded MTU")
            tx[a] += 1
            rx[b] += 1
            short[a,b] += 1
        frame = decode_ethernet(raw,PROFILE)[2]
        kinds[frame.kind] += 1
        if frame.kind == 1:
            nonce = frame.fields["nonce"]
            need(b == 255 and nonce not in hellos, "ambiguous HELLO")
            hellos[nonce] = a,n
        elif frame.kind == 2:
            nonce = frame.fields["initiator_nonce"]
            need(nonce not in answers, "ambiguous challenge")
            answers[nonce] = b,a
        if frame.kind >= 5:
            need(frame.kind in (5,6), "unsupported kind")
            ctx = Context.from_frame(frame)
            key = raw[:12],ctx.identity
            if not packed:
                need(key in cache or len(cache)<64, "tap contexts")
                cache[key] = ctx
            lane[a,b] += 1
            # The first S path carries eight timeout retries. At height two,
            # only the links upstream of the miss see an additional packet.
            full = mode=="plain" or lane[a,b]==1 or (i<split and S in (a,b))
            if i>=split and EXTRA[mode]:
                route = [(src,S),(S,3-src),(3-src,S),(S,src)]
                extra = (a,b) in route[:EXTRA[mode]]
                full |= lane[a,b]==17+int(extra)
            if observe is None:
                need(full != packed, "encoding schedule")
            else:
                observe(i, a, b, ctx, raw, packed)
        else:
            need(not packed, "compact control")
        if frame.kind != 1:
            links[a,b] += n
        entry = pack("<IIII",sec,micros,len(raw),len(raw))+raw
        output.write(entry)
        digest.update(entry)
    need(not source.read(1), "trailing record")
    need(len(hellos) == 6 and hellos.keys() == answers.keys(), "missing handshake")
    for nonce,(sender,n) in hellos.items():
        initiator,peer = answers[nonce]
        need(initiator == sender, "challenge mismatch")
        links[sender,peer] += n
    return dict(expanded_sha256=digest.hexdigest(), expanded_octets=sum(links.values())+600*sum(tx.values()),
                encoded=sum(tx.values()), body_bytes=dict(sizes)), kinds, tx, rx, links, short


def check_actors(report, mode, tx, rx):
    actors = report["actors"]
    for n in (1,2,R,S):
        a = actors[str(n)]
        need(a["encoded_tx"] == tx[n] and a["encoded_rx"] == rx[n]
             and type(a["cpu_us"]) is int and a["cpu_us"]>0, "actor telemetry")
    a,s = actors[str(report["source_nft"])],actors[str(S)]
    start,ack = a["guard_send_ms"],a["guard_ack_us"]
    need(type(start) is int and type(ack) is int and a["ready_us"]//1000 <= start
         and start*1000 <= ack < a["complete_us"], "repair phase")
    if mode in ("data","receipt"):
        retry = a["guard_retry_ms"]
        need(type(retry) is int and start+1000 <= retry and retry*1000 <= ack, "retry timer")
        evict,miss,restore = (s[k] for k in ("evicted_us","miss_us","restored_us"))
        need(all(type(v) is int for v in (evict,miss,restore)) and
             a["ready_us"] <= evict <= miss <= restore <= ack and
             start*1000 <= miss and retry*1000 <= restore and 0 < ack-miss <= 2000000,
             "cache recovery")
    else:
        need("guard_retry_ms" not in a and not set(s).intersection(("miss_us","evicted_us","restored_us")),
             "unexpected repair")
