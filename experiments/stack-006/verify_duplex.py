"""STACK-006 offline review. No network, private keys or payload decryption."""
from io import BytesIO
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"stack-004"))
from verify_live import (A, B, R, S, EPOCH, PROFILE, PEERS, HEADER, Directed, digest,
                         issuer_history, message_id, need, records, rule, statement, unique)
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

BINARY = "077f7110c2f10ec30e7de248c4f73ca20b935ff0730378ad244419fbe321043f"
WINDOW_BINARY = "67b0e7f92bdb0963225d97af0207a6d0507642f23e56baa51b52117bfbcd1f18"


class Replay(Directed):
    latest_renewal = last_issued_delta = 59

    def advertise(self, relays, seen):
        for a,b in ((A,B), (B,A)):
            for relay in relays:
                origin = self.get(4, a, relay).fields
                suffix = self.get(4, relay, b).fields
                need(origin["nodes"] == ((a,1),) and origin["edges"] == ()
                     and suffix["nodes"] == ((relay,1),(a,1)) and suffix["edges"] == ((rule(relay,a),1),)
                     and suffix["node_signatures"][1:] == origin["node_signatures"]
                     and all(origin[k] == suffix[k] for k in ("nonce","issued","expires"))
                     and origin["nonce"] not in seen and any(origin["nonce"]), "announcement round")
                seen.add(origin["nonce"])


def window_timers(a, p, k):
    sent, retry = a["send_ms"], a["retry_ms"]
    for stamps in (sent, retry):
        need(len(stamps) == 8 and all(type(t) is int and 0 <= t < 60000 for t in stamps)
             and stamps == sorted(stamps), "window timestamps")
    base = a["prior_base"]
    need(type(base) is int and base%128 == 0 and (k-7)*128 <= base < k*128, "drained window")
    need(p["lost_data"] == p["lost_receipts"] == 4, "wrong losses")
    need(sent[0]*1000 <= a["first_us"] and sent[-1]*1000 <= p["stopped_us"]
         and retry[0]*1000 <= a["retry_us"] and retry[-1]*1000 <= a["resumed_us"]
         and all(end-start >= 1000 for start,end in zip(sent,retry,strict=True)), "window retry")
    need(type(a["first_ack_us"]) is int and a["retry_us"] <= a["first_ack_us"] <= a["resumed_us"],
         "first recovery")


def results(r, src, dst, size, total, loss, early, retries, duplicates, receipt_retry, delayed=0):
    actors, times = r["actors"], r["times"]
    a,b,p,q = (actors[str(n)] for n in (src,dst,R,S))
    count, confirmed = (loss,loss*128) if early else (total,size)
    receipts = {"RECEIPT": count}
    if delayed:
        receipts["DUPLICATE_RECEIPT"] = delayed
    need(a["prefix"] == b["prefix"] == confirmed and a["counts"] == receipts
         and b["counts"] == {"NEW":count,"DUPLICATE":duplicates+receipt_retry+delayed}
         and p["counts"] == {"FORWARD":2*loss-retries+duplicates+2*delayed}
         and q["counts"] == {"FORWARD":2*(count-loss+retries)+receipt_retry}, "delivery accounting")
    need(a["refusal"] == "NO_AUTHORIZED_ROUTE" and q["refusal"] == "POLICY_DENIED", "withdrawal")
    stop = p["stopped_us"]
    stamps = [a["first_us"], stop, times["exit_us"], times["checked_us"],
              a["retry_us"], a["resumed_us"], times["ack_us"]]
    if early:
        need("complete_us" not in a and "result" not in b and "refresh_us" not in times, "false completion")
    else:
        stamps.extend([times["refresh_us"],a["ready_us"],a["complete_us"]])
    stamps.append(times["withdraw_us"])
    need(all(type(v) is int and 0 <= v < 60000000 for v in stamps) and stamps == sorted(stamps), "timer order")
    if retries == 8:
        window_timers(a, p, loss-retries)
    else:
        need(a["retry_us"]//1000 >= a["first_us"]//1000+1000, "timer order")
    delta = a["resumed_us"]-stop
    need(0 < delta <= 2000000, "recovery bound")
    for actor, reason in ((a,"receipt timeout"),(b,"alternate duplicate")):
        f = actor["failure"]
        if r["fault"] == "carrier":
            reason = "carrier"
            need(0 <= f["at_us"]-times["exit_us"] <= 500000, "carrier bound")
        need(f["peer"] == R and f["reason"] == reason and type(f["at_us"]) is int
             and stop <= f["at_us"] <= a["resumed_us"], "detection")
    if size == 1000000:
        need(not early and a["complete_us"] > 5000000, "did not cross lease")
    return confirmed, delta


def check(r, boot, data=None, *, window=False):
    """Omitting the large data capture checks only the issuer, reports and statements."""
    return review_full(r, boot, data, window=window, mode=None,
                       schedule="STACK-007" if window else "STACK-006",
                       binary=WINDOW_BINARY if window else BINARY)


def review_full(r, boot, data, *, window, mode, schedule, binary, timed=None, local=None,
                rotating_issuer=None):
    """Verify full frames, including a previously expanded COMPACT-002 trace."""
    need((schedule in ("STACK-010", "STACK-011")) == (local is not None) and
         (schedule == "STACK-011") == (rotating_issuer is not None), "local trust scope")
    profile = PROFILE if local is None else local.profile
    src, size, early = r["source_nft"], r["bytes"], r["early"]
    need(type(src) is int and src in (A,B) and type(size) is int and size in (8193,1000000)
         and type(early) is bool and r["fault"] in ("carrier","silent") and r["profile"] == profile.hex()
         and r["schedule"] == schedule
         and r["links_removed"] is True and r["independent_operators"] is False
         and r["live_finality"] is False and r["go_binary_sha256"] == binary, "scope")
    roles = r["languages"]
    need(set(roles) == set(map(str,PEERS)) and (roles["1"],roles["2"]) == ("go","python")
         and {roles["3"],roles["4"]} == {"go","python"}, "roles")
    dst = 3-src
    total = (size+127)//128
    retries, duplicates = (8,4) if window else (1,1)
    k = total//2
    loss = k+retries
    need(r["loss_chunk"] == k+1, "fault position")
    repeat = int(mode=="receipt")
    delayed = int(mode == "delayed")
    confirmed, delta = results(r, src, dst, size, total, loss, early, retries, duplicates, repeat, delayed)
    interval = 256 if delayed and size == 1000000 else 512
    if timed is None:
        before, after = (k-1)//interval, (total-loss-1)//interval
    else:
        need(schedule in ("STACK-009", "STACK-010", "STACK-011") and window and not early and mode is None,
             "timer scope")
        before, after = map(len, timed)
    boundary = 20+4*k+8*before+retries*5+duplicates*2+4*delayed
    count = boundary if early else boundary+11+4*(total-loss)+4*after
    count += 3*repeat+int(mode=="data")
    need(r["full_frames"] == count and len(bytes.fromhex(r["pcap_sha256"])) == 32, "frame total")
    plan = [("initial", PEERS, None)]
    if not early:
        plan.append(("refresh",(dst,src,S),None))
    plan.append(("withdrawal",(S,dst,src),[src,dst]))
    issuer = issuer_history if rotating_issuer is None else rotating_issuer
    states, labels, stamps = issuer(r, boot, plan, 60, local=local)
    need(states[0].checkpoint.timestamp == EPOCH, "initial time")
    for n in PEERS:
        need(r["actors"][str(n)]["heads"] == (labels[:1] if n == R else labels), "state transition")
    for (stage,_,_), state in zip(plan[1:], states[1:], strict=True):
        event = "withdraw_us" if stage=="withdrawal" else "refresh_us"
        age = EPOCH+r["times"][event]//1000000-state.checkpoint.timestamp
        need(0 <= age <= 1, "issuer time")
    endpoints = r["endpoint_statements"]
    need(set(endpoints) == ({"start"} if early else {"start","result"}), "completion claims")
    content = (bytes(range(251))*(size//251+1))[:size]
    checksum = digest(content)
    stream = bytes.fromhex(endpoints["start"]["stream"])
    need(checksum.hex() == r["source_sha256"] and any(stream) and len(stream)==16, "manifest")
    for stage, record in endpoints.items():
        n, index = (src,0) if stage == "start" else (dst,1)
        need(record["nft"] == n and record["stream"] == stream.hex(), "stream binding")
        key = Ed25519PublicKey.from_public_bytes(states[index].nodes[n].signing_key)
        signed = statement(stage, states[index].checkpoint.block_hash, n, stream, size, checksum)
        key.verify(bytes.fromhex(record["signature"]), signed)
        if stage == "result":
            need(r["actors"][str(dst)]["result"] == dict(size=size, digest=checksum.hex(),
                 stream=stream.hex(), signature=record["signature"]), "result")
    result = dict(recovery_us=delta, confirmed_bytes=confirmed, signed_completion=not early,
                  issuer_frames=len(stamps), data_verified=False, verified_data_frames=0,
                  independent_operators=False, live_finality=False)
    if window:
        result.update(first_recovery_us=r["actors"][str(src)]["first_ack_us"]-r["actors"][str(R)]["stopped_us"],
                      retries=retries+int(mode in ("data","receipt"))+delayed,
                      duplicate_deliveries_suppressed=duplicates+repeat+delayed)
    if data is None:
        need(size == 1000000, "short capture required")
        return result

    need(digest(data).hex()==r["pcap_sha256"], "data capture")
    frames, clocks = records(data, count)
    origin = r["activation_ns"]//1000
    us = lambda stamp: stamp[0]*1000000+stamp[1]
    need(stamps[11] <= clocks[0] and us(clocks[19]) <= origin <= us(clocks[20])
         and clocks[boundary-1] <= stamps[12], "activation or recovery phase")
    if rotating_issuer is not None:
        # All retry receipts precede the cutoff. The renewed session
        # starts after the last new issuer frame and relay activation.
        relay = r["actors"][str(S)]["rotation"]
        cutoff = (states[1].checkpoint.timestamp-EPOCH)*1000000
        need(us(clocks[boundary-1])-origin <= cutoff+1 and
             us(clocks[boundary])-origin >= relay["activated"]-1 and
             stamps[23] <= clocks[boundary] and clocks[-1] <= stamps[24], "rotation barrier")
    elif not early:
        need(stamps[14] <= clocks[boundary] and clocks[-1] <= stamps[15], "refresh order")
    need(us(clocks[boundary-4*retries])-origin >= r["actors"][str(src)]["retry_us"]-1
         and us(clocks[boundary-1])-origin <= r["times"]["withdraw_us"], "captured retry time")
    if window:
        a = r["actors"][str(src)]
        for relay,name in ((R,"send_ms"),(S,"retry_ms")):
            ticks = [us(t)-origin for f,t in zip(frames[:boundary],clocks,strict=False)
                     if f[20]==5 and f[11]==src and f[5]==relay]
            need(len(ticks) == (loss+delayed if relay == R else retries)
                 and all(t >= ms*1000-1 for t,ms in zip(ticks[-retries:],a[name],strict=True)),
                 "captured window order")
            if delayed and relay == R:
                # The first flight has only one slot. Per-link FIFO and the
                # signed packet checks below identify the retry and replies.
                returns = [us(t)-origin for f,t in zip(frames[:boundary],clocks,strict=False)
                           if f[20]==6 and f[11]==R and f[5]==src]
                p = r["actors"][str(R)]
                need(len(returns) == k+1 and 999000 <= ticks[1] < 2000000
                     and returns[0] >= p["released_us"]-1, "delayed receipt capture")
                result.update(retry_tap_us=ticks[1]-ticks[0], receipt_gap_us=returns[1]-returns[0])
    if size==1000000:
        need(us(clocks[-1])-origin > 5000000, "short capture duration")

    log = Replay(BytesIO(data), states[0])
    log.setup()
    seen = set()

    def part(i):
        pos = i*128
        body = content[pos:pos+128]
        clear = HEADER.pack(b"IXT1", 2, 0, len(body), stream, pos, size, checksum)+body
        return message_id(clear), digest(clear)

    def transfer(begin, end, via, relays):
        rounds = 0
        for i in range(begin,end):
            if timed is not None:
                # Multiple timed rounds may bind to the same prefix at idle.
                positions = timed[0 if via == R else 1]
                while rounds < len(positions) and positions[rounds] == i:
                    log.advertise(relays,seen)
                    rounds += 1
            elif i>begin and (i-begin)%interval==0:
                log.advertise(relays,seen)
                rounds += 1
            msg, req = part(i)
            if i == 0 and delayed:
                log.packet(5, src, via, dst, msg, req)
                log.packet(6, dst, via, src, msg, req)
            if i == loss+16 and mode in ("data","receipt"):
                log.packet(5, src, via, dst, msg, req, probe=mode=="data")
                if mode=="receipt":
                    log.packet(6, dst, via, src, msg, req, probe=True)
            log.packet(5, src, via, dst, msg, req)
            log.packet(6, dst, via, src, msg, req)
        return rounds

    log.begin(frames[20:boundary])
    rounds = transfer(0,k,R,(R,S))
    for i in range(k,loss):
        msg, req = part(i)
        reached = i < k+duplicates
        log.packet(5, src, R, dst, msg, req, probe=not reached)
        if reached:
            log.packet(6, dst, R, src, msg, req, probe=True)
        log.packet(5, src, S, dst, msg, req)
        log.packet(6, dst, S, src, msg, req)
    if not early:
        log.begin(frames[boundary:])
        log.renew(states[1])
        rounds += transfer(loss,total,S,(S,))
        probe = b"revocation check"
        log.packet(5, src, S, dst, message_id(probe), digest(probe), probe=True)
    need(rounds == before+after, "round count")
    return dict(result, verified_data_frames=log.done(r), data_verified=True, reannouncements=rounds)


def verify(directory, *, reports_only=False, window=False):
    def read(name, limit):
        with (directory/name).open("rb") as f:
            data = f.read(limit+1)
        need(len(data) <= limit, "evidence bound")
        return data
    report = json.loads(read("report.json",65536), object_pairs_hook=unique)
    partial = reports_only and report["bytes"] == 1000000
    return check(report, read("boot.pcap",28000), None if partial else read("transfer.pcap",40000000),
                 window=window)


if __name__ == "__main__":
    if len(sys.argv) == 2:
        review = verify(Path(sys.argv[1]))
    elif len(sys.argv) == 3 and sys.argv[1] == "--window":
        review = verify(Path(sys.argv[2]), window=True)
    else:
        sys.exit("usage: verify_duplex.py [--window] EVIDENCE_DIRECTORY")
    print(json.dumps(review, indent=2))
