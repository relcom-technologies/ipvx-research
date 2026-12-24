"""Check evidence for a timed route refresh or expiration and a pending window."""
from collections import defaultdict
from io import BytesIO
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"stack-004")]
from verify_live import Directed, SIZE, issuer_history, need, records, unique, statement, HEADER, message_id
from endpoint import prefix_statement
from network import A, B, R, S, PROFILE, PEERS, EPOCH, rule, view
from bcp.wire import Reject, decode_ethernet, digest

# Number of complete chunks, total captured data-link frames, refresh rounds.
MODES = {"renew":(65,312,4), "expire":(36,164,0), "withdraw":(28,156,2)}


class Capture(Directed):
    last_issued_delta = 9

    def begin(self, frames):
        super().begin(frames)
        self.updates = defaultdict(list)

    def announcements(self, a, b):
        queue = self.lanes[a,b]
        while queue and queue[0][20] == 4:
            self.updates[a,b].append(super().get(4,a,b).fields)

    def get(self, kind, a, b):
        if self.lanes is not None:
            self.announcements(a,b)
        return super().get(kind,a,b)

    def finish(self, report, rounds):
        for a,b in list(self.lanes):
            self.announcements(a,b)
        nonces = set()
        for src, dst in ((A,B),(B,A)):
            for relay in (R,S):
                origins, suffixes = self.updates[src,relay], self.updates[relay,dst]
                need(len(origins) == len(suffixes) == rounds, "renewal count")
                for i,(origin, suffix) in enumerate(zip(origins,suffixes,strict=True), 1):
                    need(origin["nodes"] == ((src,1),) and origin["edges"] == () and
                         suffix["nodes"] == ((relay,1),(src,1)) and suffix["edges"] == ((rule(relay,src),1),)
                         and suffix["node_signatures"][1:] == origin["node_signatures"]
                         and (origin["nonce"],origin["issued"],origin["expires"]) ==
                             (suffix["nonce"],suffix["issued"],suffix["expires"]), "route binding")
                    need(origin["nonce"] not in nonces and any(origin["nonce"]), "origin nonce")
                    nonces.add(origin["nonce"])
                    need(EPOCH+1700*i//1000 <= origin["issued"] <= EPOCH+(1700*i+299)//1000, "route time")
        return self.done(report)


def observation(report, labels, src, count, rounds, stream, content, log):
    actors, mode = report["actors"], report["mode"]
    dst = 3-src
    a,b,r,s = (actors[str(n)] for n in (src,dst,R,S))
    expected = [{"RECEIPT":count},{"NEW":count},{"FORWARD":2*count},{}]
    if mode == "withdraw":
        expected[2]["POLICY_DENIED"] = 8
    for position,(actor, counts) in enumerate(zip((a,b,r,s),expected,strict=True)):
        if rounds:
            counts["CACHE_ROUTE"] = 2*rounds
        need(actor["counts"] == counts and [actor["initial"],actor["latest"]] == labels, "actor report")
        origins = actor["origins_us"]
        need(len(origins) == (rounds if position < 2 else 0), "origin reports")
        for i, t in enumerate(origins,1):
            need(i*1700000 <= t < i*1700000+301000, "refresh schedule")
    batches = a["batch_us"]
    need(len(batches) == (12 if mode == "renew" else 8), "number of batches")
    for i, t in enumerate(batches):
        need(i*650000 <= t < i*650000+151000, "send schedule")
    need(a["outstanding_at_update"] == 8 and
         batches[7] <= r["queued_us"] <= s["applied_us"] <= b["applied_us"] <=
         a["applied_us"] <= r["applied_us"] <= r["processed_us"] < r["queued_us"]+1000000, "window timing")
    if mode == "renew":
        need("refusal" not in a and "denied_us" not in a and r["processed_us"] <= batches[8], "renewal")
    else:
        need(a["refusal"] == "NO_AUTHORIZED_ROUTE" and a["denied_us"] >= a["applied_us"], "refusal")
        if mode == "expire":
            need(5200000 <= a["denied_us"] < 5351000, "expiry point")
        else:
            need(a["denied_us"] <= r["applied_us"], "revocation timing")
    size = min(SIZE,count*128)
    need(a["prefix"] == b["prefix"] == size and b["digest"] == digest(content[:size]).hex(), "prefix")
    signed = prefix_statement(bytes.fromhex(labels[-1]),dst,stream,SIZE,size,digest(content[:size]))
    log.keys[dst].verify(bytes.fromhex(b["signature"]), signed)
    return r["processed_us"]-r["queued_us"]


def check(report, boot, data):
    src, mode = report["source_nft"], report["mode"]
    need(type(src) is int and src in (A,B) and mode in MODES and report["profile"] == PROFILE.hex()
         and report["links_removed"] is True and report["independent_operators"] is False
         and report["live_finality"] is False and report["bytes"] == SIZE, "scope")
    dst = 3-src
    count, total, rounds = MODES[mode]
    need(digest(data).hex() == report["pcap_sha256"], "data capture")
    frames, stamps = records(data,total)
    revoked = [src,dst] if mode == "withdraw" else None
    plan = [("initial", PEERS, None), ("next", (S,dst,src,R), revoked)]
    states, labels, control = issuer_history(report,boot,plan,10)
    boundary = 156 if rounds else 140
    need(control[11] <= stamps[0] and stamps[boundary-1] <= control[12]
         and (boundary == total or control[15] <= stamps[boundary]), "issuance order")
    need(states[0].checkpoint.timestamp == EPOCH and
         EPOCH+4 <= states[1].checkpoint.timestamp <= EPOCH+5, "checkpoint times")
    combined = view(*states)
    combined.check(PROFILE,states[0].checkpoint,EPOCH+9)
    for via in (R,S):
        try:
            combined.authorize_path((src,via,dst),((rule(src,via),1),(rule(via,dst),1)),
                                    connection=(rule(src,dst),1), traffic=0, size=216, max_hops=2)
        except Reject as err:
            need(err.code == "POLICY_DENIED" and bool(revoked), "unexpected path denial")
        else:
            need(not revoked, "revoked route available")
    log = Capture(BytesIO(data),states[0])
    log.setup()
    log.begin(frames[20:])
    initial = report["endpoint_statements"]["start"]
    stream = bytes.fromhex(initial["stream"])
    content = (bytes(range(251))*(SIZE//251+1))[:SIZE]
    need(set(report["endpoint_statements"]) == {"start"} and initial["nft"] == src
         and report["source_sha256"] == digest(content).hex() and len(stream) == 16 and any(stream), "manifest")
    signed = statement("start",states[0].checkpoint.block_hash,src,stream,SIZE,digest(content))
    log.keys[src].verify(bytes.fromhex(initial["signature"]), signed)
    batch = set()
    for i in range(max(36,count)):
        start = i*128
        part = content[start:start+128]
        record = HEADER.pack(b"IXT1",2,0,len(part),stream,start,SIZE,digest(content))+part
        msg, req = message_id(record), digest(record)
        if 28 <= i < 36:
            batch.add(msg)
        log.packet(5,src,R,dst,msg,req,probe=i >= count)
        if i < count:
            log.packet(6,dst,R,src,msg,req)
    # Bind the barrier to the eight actual first hops, even if PCAP
    # delivery on independent links is interleaved.
    held = [decode_ethernet(raw,PROFILE)[2] for raw in frames[boundary-8:boundary]]
    need(all(f.kind == 5 and f.fields["hop_index"] == 0 for f in held)
         and {f.fields["message"] for f in held} == batch, "wrong held window")
    log.finish(report,rounds)
    duration = observation(report, labels, src, count, rounds, stream, content, log)
    return dict(source=src, mode=mode, data_frames=total, issuer_frames=16, deliveries=count,
                signed_prefix=min(SIZE,count*128), outstanding=8, reported_window_us=duration,
                independent_operators=False, live_finality=False)


def verify(directory):
    def read(name, limit):
        with (directory/name).open("rb") as file:
            data = file.read(limit+1)
        need(len(data) <= limit, "evidence bound")
        return data
    return check(json.loads(read("report.json",65536),object_pairs_hook=unique),
                 read("boot.pcap",28000), read("transfer.pcap",480000))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: verify_lease.py EVIDENCE_DIRECTORY")
    print(json.dumps(verify(Path(sys.argv[1])),indent=2))
