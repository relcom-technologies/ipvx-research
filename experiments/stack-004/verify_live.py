"""Audit one STACK-004 transcript from pinned public test material, offline."""
from collections import defaultdict, deque
from contextlib import ExitStack, closing
from io import BytesIO
import json
from pathlib import Path
from struct import pack
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent.parent/"bootstrap-002"))
from verify_boot import records
from bootstrap import Pins, Port
from link_record import accept, question, registration
from network import A, B, R, S, EPOCH, PROFILE, START, REGISTRY, PEERS, mac, registry, rule, snapshot
from bcp.wire import decode_ethernet, digest, domain
from record import statement
from replay import Transcript, need, unique
from transfer import message_id, HEADER

SIZE = 8193


def issuer_capture(report, boot, plan, count, local):
    """Check capture metadata and bind the enrollment to the selected pins."""
    summary = report["bootstrap"]
    frames, stamps = records(boot, count)
    need(summary["sha256"] == digest(boot).hex() and summary["frames"] == count and
         summary["octets"] == sum(map(len, frames)), "issuer capture")
    trust = report["test_trust"]
    expected = {"witnesses"} | {label for label,_,_ in plan}
    need(set(trust) == expected and set(summary["pins"]) == set(map(str, PEERS)), "trust set")
    if local is None:
        pins = Pins(PROFILE, 0, START, tuple(map(bytes.fromhex, trust["witnesses"])))
        namespace = REGISTRY
        devices = tuple(bytes.fromhex(summary["pins"][str(n)]) for n in PEERS)
    else:
        # Locally provisioned inputs are authoritative even if a report
        # supplies a self-consistent set of different keys.
        pins = Pins(local.profile, 0, local.start, local.witnesses)
        namespace, devices = local.namespace, local.devices
        need(trust["witnesses"] == [key.hex() for key in pins.keys] and
             summary["pins"] == {str(n): pin.hex() for n, pin in zip(PEERS, devices, strict=True)},
             "local witness or device mismatch")
    nonces, rows, traffic = set(), [], {}
    for i, n in enumerate(PEERS):
        query, reply = frames[2*i:2*i+2]
        nonce = question(n, query, expected_profile=pins.profile)[-32:]
        need(nonce not in nonces, "repeated challenge")
        nonces.add(nonce)
        rows.append(registration(n, query, devices[i], reply, expected_profile=pins.profile))
        traffic[n] = [1, len(reply), 1, len(query), 0, 0]
    return frames, stamps, pins, namespace, rows, traffic


def issuer_counters(summary, traffic):
    counters = {}
    for n, values in traffic.items():
        counters[f"ibc{n}"] = values
        counters[f"iba{n}"] = values[2:4]+values[:2]+[0, 0]
    need(counters == summary["counters"], "issuer counters")


def issuer_history(report, boot, plan, duration, *, local=None):
    """Verify issuer Ethernet frames against an experiment's local plan."""
    count = 8+sum(len(members) for _,members,_ in plan)
    frames, stamps, pins, namespace, rows, traffic = issuer_capture(report, boot, plan, count, local)
    trust = report["test_trust"]
    states, labels = [], []
    with tempfile.TemporaryDirectory() as work, ExitStack() as stack:
        ports = {n: stack.enter_context(closing(Port(Path(work)/str(n), pins, provision=True))) for n in PEERS}
        it = iter(frames[8:])
        for height, (label, members, withdrawal) in enumerate(plan, 1):
            required = registry(rows, withdrawal)
            for n in members:
                frame = next(it)
                bundle = accept(ports[n], n, frame, now=EPOCH+duration, trusted=True,
                                namespace=namespace)
                head = ports[n].current(now=EPOCH+duration, trusted=True)
                need(bundle == trust[label] and bundle["registry"] == required and head.height == height
                     and EPOCH <= head.timestamp < EPOCH+duration, "different signed state")
                traffic[n][2] += 1
                traffic[n][3] += len(frame)
            states.append(snapshot(head, required, profile=pins.profile, namespace=namespace))
            labels.append(head.identity.hex())
    issuer_counters(report["bootstrap"], traffic)
    return states, labels, stamps


def bootstrap(report, boot, data_times, src, dst, early):
    plan = [("initial", PEERS, None)]
    if not early:
        plan.append(("refresh", (dst, src, S), None))
    plan.append(("withdrawal", (S, dst, src), [src,dst]))
    states, labels, stamps = issuer_history(report, boot, plan, 4)
    need(stamps[11] <= data_times[0] and data_times[26] <= stamps[12], "retry outside initial state")
    if not early:
        need(stamps[14] <= data_times[27] and data_times[-1] <= stamps[15], "refresh order")
    for n in PEERS:
        need(report["actors"][str(n)]["heads"] == (labels[:1] if n == R else labels), "actor state")
    return states


class Directed(Transcript):
    """Use one FIFO per directed link after the synchronous setup."""
    lanes = None
    latest_renewal = 3

    def begin(self, frames):
        need(not self.lanes or not any(self.lanes.values()), "unconsumed previous phase")
        self.lanes = defaultdict(deque)
        # Broadcast HELLO has no destination MAC. Each matching CHALLENGE
        # binds exactly one HELLO nonce to the responder's link.
        answers = {}
        for raw in frames:
            if raw[20] == 2:
                f = decode_ethernet(raw, self.state.profile)[2].fields
                nonce = f["initiator_nonce"]
                need(nonce not in answers, "ambiguous challenge")
                answers[nonce] = f["responder"]
        for raw in frames:
            sender, peer = raw[11], raw[5]
            if raw[20] == 1:
                nonce = decode_ethernet(raw, self.state.profile)[2].fields["nonce"]
                peer = answers.pop(nonce, None)
                need(peer in (A, B), "unbound HELLO")
            self.lanes[sender, peer].append(raw)
        need(not answers, "missing HELLO")

    def get(self, k, a, b):
        if self.lanes is not None:
            need(self.lanes[a,b], "missing directed frame")
            raw = self.lanes[a,b].popleft()
            self.input = BytesIO(pack("<IIII", 1, 0, len(raw), len(raw))+raw)
        return super().get(k, a, b)

    def renew(self, latest):
        need(latest.profile == self.state.profile, "different renewal profile")
        prior = set(self.sessions.values())
        self.sessions.clear()
        self.sequences.clear()
        self.state = latest
        for n in (A, B):
            hello = self.get(1, S, n).fields
            challenge = self.get(2, n, S)
            confirm = self.get(3, S, n)
            f = challenge.fields
            need(hello["node"] == S and hello["mac"] == mac(S) and hello["epoch"] == 1
                 and hello["roles"] == latest.nodes[S].roles and hello["nonce"] == f["initiator_nonce"]
                 and challenge.body[:-64] == confirm.body[:-64]
                 and f["session"] == digest(domain("session")+self.state.profile+challenge.body[:248])
                 and f["session"] not in prior and EPOCH+200 <= f["expires"] <= EPOCH+200+self.latest_renewal,
                 "renewal handshake")
            for role, nft in (("initiator", S), ("responder", n)):
                need(f[role] == nft and f[role+"_epoch"] == 1 and f[role+"_mac"] == mac(nft)
                     and f[role+"_roles"] == latest.nodes[nft].roles, "renewal binding")
            prior.add(f["session"])
            self.sessions[S,n] = self.sessions[n,S] = f["session"]
        for a,b in ((A,B), (B,A)):
            origin = self.get(4, a, S).fields
            suffix = self.get(4, S, b).fields
            need(origin["nodes"] == ((a,1),) and suffix["nodes"] == ((S,1),(a,1))
                 and suffix["edges"] == ((rule(S,a),1),)
                 and suffix["node_signatures"][1:] == origin["node_signatures"], "renewal route")

    def done(self, report):
        need(not any(self.lanes.values()), "unexpected frame")
        return self.check_totals(report)


def actor_results(report, src, dst, early):
    actors, times = report["actors"], report["times"]
    a,b,r,s = (actors[str(n)] for n in (src,dst,R,S))
    count, total = (1, 128) if early else (65, SIZE)
    need(a["prefix"] == b["prefix"] == total and a["counts"] == {"RECEIPT":count}
         and b["counts"] == {"NEW":count,"DUPLICATE":1} and r["counts"] == {"FORWARD":2}
         and s["counts"] == {"FORWARD":2*count}, "actor counts")
    need(a["refusal"] == "NO_AUTHORIZED_ROUTE" and s["refusal"] == "POLICY_DENIED", "withdrawal")
    stop = r["stopped_us"]
    need(0 <= a["first_us"] <= stop <= times["exit_us"] <= times["checked_us"] <= a["retry_us"]
         <= a["resumed_us"] <= times["ack_us"] <= times["withdraw_us"] < 4000000
         and a["retry_us"]//1000 >= a["first_us"]//1000+1000
         and 0 < a["resumed_us"]-stop <= 2000000, "timer")
    for end, why in ((a,"receipt timeout"), (b,"alternate duplicate")):
        failure = end["failure"]
        if report["fault"] == "carrier":
            why = "carrier"
            need(0 <= failure["at_us"]-times["exit_us"] <= 500000, "carrier bound")
        need(failure["peer"] == R and failure["reason"] == why and
             stop <= failure["at_us"] <= a["resumed_us"], "detection")
    if early:
        need("complete_us" not in a and "result" not in b and "refresh_us" not in times, "false completion")
    else:
        need(times["ack_us"] <= times["refresh_us"] <= a["ready_us"] <= a["complete_us"] <=
             times["withdraw_us"], "renewal time")
    return a["resumed_us"]-stop


def check(report, boot, data):
    src = report["source_nft"]
    need(type(src) is int and src in (A,B) and type(report["early"]) is bool and
         report["fault"] in ("carrier","silent") and report["profile"] == PROFILE.hex() and
         report["links_removed"] is True and report["independent_operators"] is False
         and report["live_finality"] is False and report["bytes"] == SIZE, "scope")
    dst, early = 3-src, report["early"]
    need(digest(data).hex() == report["pcap_sha256"], "data capture")
    frames, stamps = records(data, 27 if early else 294)
    states = bootstrap(report, boot, stamps, src, dst, early)
    log = Directed(BytesIO(data), states[0])
    log.setup()
    content = (bytes(range(251))*(SIZE//251+1))[:SIZE]
    checksum = digest(content)
    endpoints = report["endpoint_statements"]
    need(set(endpoints) == ({"start"} if early else {"start","result"}) and
         report["source_sha256"] == checksum.hex(), "manifest")
    stream = bytes.fromhex(endpoints["start"]["stream"])
    need(any(stream) and len(stream) == 16, "stream")
    for stage, record in endpoints.items():
        n, index = (src, 0) if stage == "start" else (dst, 1)
        need(record["nft"] == n and record["stream"] == stream.hex(), "stream binding")
        signed = statement(stage, states[index].checkpoint.block_hash, n, stream, SIZE, checksum)
        log.keys[n].verify(bytes.fromhex(record["signature"]), signed)
        if stage == "result":
            result = report["actors"][str(dst)]["result"]
            need(result == dict(size=SIZE, digest=checksum.hex(), stream=stream.hex(),
                                signature=record["signature"]), "result")

    def part(i):
        start = i*128
        piece = content[start:start+128]
        clear = HEADER.pack(b"IXT1", 2, 0, len(piece), stream, start, SIZE, checksum)+piece
        return message_id(clear), digest(clear)

    log.begin(frames[20:27])
    msg, req = part(0)
    log.packet(5, src, R, dst, msg, req)
    # First receipt reached R but was never forwarded.
    log.packet(6, dst, R, src, msg, req, probe=True)
    log.packet(5, src, S, dst, msg, req)
    log.packet(6, dst, S, src, msg, req)
    if not early:
        log.begin(frames[27:])
        log.renew(states[1])
        for i in range(1, 65):
            msg, req = part(i)
            log.packet(5, src, S, dst, msg, req)
            log.packet(6, dst, S, src, msg, req)
        probe = b"revocation check"
        log.packet(5, src, S, dst, message_id(probe), digest(probe), probe=True)
    count = log.done(report)
    delta = actor_results(report, src, dst, early)
    return dict(data_frames=count, issuer_frames=report["bootstrap"]["frames"], reported_recovery_us=delta,
                signed_completion=not early, confirmed_bytes=128 if early else SIZE,
                source=src, fault=report["fault"], live_finality=False, independent_operators=False)


def verify(directory):
    def read(name, limit):
        with (directory/name).open("rb") as file:
            data = file.read(limit+1)
        need(len(data) <= limit, "evidence bound")
        return data
    return check(json.loads(read("report.json",65536), object_pairs_hook=unique),
                 read("boot.pcap",28000), read("transfer.pcap",460000))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: verify_live.py EVIDENCE_DIRECTORY")
    print(json.dumps(verify(Path(sys.argv[1])), indent=2))
