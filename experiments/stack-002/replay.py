"""Audit one STACK-002 public test transcript offline. No sockets or private keys."""
from collections import Counter
from hashlib import file_digest
import json
from pathlib import Path
from struct import pack, unpack
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent / "stack-001")]
from network import (A, B, R, S, EPOCH, LABELS, LINKS, PROFILE, START, Pins, mac,
                     owner, registry, resolve, rule, snapshot)
from bootstrap import validate
from bcp.wire import decode_ethernet, digest, domain, signing_inputs
from record import statement
from transfer import CHUNK, HEADER, message_id


def need(valid, message):
    if not valid:
        raise ValueError(message)


def unique(pairs):
    need(len(dict(pairs)) == len(pairs), "duplicate report field")
    return dict(pairs)


def public_state(report, source, target):
    trust = report["test_trust"]
    pins = Pins(PROFILE, 0, START, tuple(bytes.fromhex(k) for k in trust["witnesses"]))
    pins.fingerprint()
    before, after = trust["initial"], trust["withdrawal"]
    initial = validate(pins, bytes.fromhex(before["record"]))
    final = validate(pins, bytes.fromhex(after["record"]))
    need(initial.height == 1 and initial.predecessor == START and initial.timestamp == EPOCH
         and initial.identity.hex() == report["initial_checkpoint"], "initial anchor")
    need(final.height == 2 and final.predecessor == initial.identity and EPOCH <= final.timestamp <= EPOCH+4
         and final.identity.hex() == report["final_checkpoint"], "final anchor")
    registrations = before["registry"]["registrations"]
    need(before["registry"] == registry(registrations) and
         after["registry"] == registry(registrations, [source, target]), "unexpected registry change")
    for record, head in [(before, initial), (after, final)]:
        state = snapshot(head, record["registry"])
        for nft, label in LABELS.items():
            name = label.decode()
            need(resolve(head, state, name, record["proofs"][name], head.timestamp) == nft, "name binding")
    need(state.connections[rule(source, target)].status == 2 and
         state.connections[rule(target, source)].status == 1, "wrong withdrawal")
    return snapshot(initial, before["registry"])


def verify_endpoints(report, state, source, target, total):
    content = (bytes(range(251)) * (total//251+1))[:total]
    checksum = digest(content)
    records = report["endpoint_statements"]
    identity = bytes.fromhex(records["start"]["stream"])
    need(any(identity) and checksum.hex() == report["source_sha256"] == report["destination_sha256"],
         "content digest")
    for stage, nft in (("start", source), ("result", target)):
        row = records[stage]
        need(row["nft"] == nft and row["stream"] == identity.hex(), "endpoint role")
        key = Ed25519PublicKey.from_public_bytes(state.nodes[nft].signing_key)
        signed = statement(stage, state.checkpoint.block_hash, nft, identity, total, checksum)
        key.verify(bytes.fromhex(row["signature"]), signed)
    for pos in range(0, total, CHUNK):
        piece = content[pos:pos+CHUNK]
        raw = HEADER.pack(b"IXT1", 2, 0, len(piece), identity, pos, total, checksum) + piece
        yield message_id(raw), digest(raw)


class Transcript:
    last_issued_delta = 4

    def __init__(self, stream, state):
        self.input, self.state = stream, state
        self.keys = {n: Ed25519PublicKey.from_public_bytes(row.signing_key) for n, row in state.nodes.items()}
        self.sessions, self.sequences = {}, Counter()
        self.kinds, self.counts, self.sizes = Counter(), Counter(), Counter()
        self.packets = set()
        need(stream.read(24) == pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1), "PCAP header")

    def get(self, k, a, b):
        header = self.input.read(16)
        need(len(header) == 16, "missing frame")
        _, micros, length, original = unpack("<IIII", header)
        need(micros < 1_000_000 and 14 <= original == length <= 1514, "capture record")
        raw = self.input.read(length)
        need(len(raw) == length, "short frame")
        dst, src, frame = decode_ethernet(raw, self.state.profile)
        need(src == mac(a) and dst == (b"\xff"*6 if k == 1 else mac(b)) and frame.kind == k, "wrong hop")
        f = frame.fields
        need(f["checkpoint"] == self.state.checkpoint, "different packet checkpoint")
        signed = signing_inputs(frame)
        role = ("", "hello", "challenge", "confirm", "route_link", "hop", "hop")[k]
        self.keys[a].verify(f["signature"], signed[role])
        self.kinds[str(k)] += 1
        self.counts[a, b] += 1
        self.sizes[a, b] += length
        if k >= 4:
            self.sequences[a, b] += 1
            need(f["session"] == self.sessions[a, b] and f["sequence"] == self.sequences[a, b], "session replay or gap")
            need(EPOCH <= f["issued"] <= EPOCH+self.last_issued_delta and
                 f["expires"]-f["issued"] == (30 if k == 4 else 60),
                 "packet lifetime")
        if k == 4:
            for n, sig, message in zip(f["path"], f["node_signatures"], signed["route_nodes"], strict=True):
                self.keys[n].verify(sig, message)
        if k >= 5:
            need(digest(f["immutable"]) == f["immutable_hash"] and digest(f["ciphertext"]) == f["payload_hash"],
                 "packet integrity")
            self.keys[f["source"]].verify(f["source_signature"], signed["source"])
        return frame

    def setup(self):
        for a, b in LINKS:
            hello = self.get(1, a, b).fields
            need(hello["node"] == a and hello["mac"] == mac(a) and hello["epoch"] == 1
                 and hello["roles"] == self.state.nodes[a].roles, "HELLO identity")
            challenge = self.get(2, b, a)
            confirm = self.get(3, a, b)
            f = challenge.fields
            need(challenge.body[:-64] == confirm.body[:-64] and f["expires"] == EPOCH+200 and
                 f["initiator_nonce"] == hello["nonce"] and
                 f["session"] == digest(domain("session") + self.state.profile + challenge.body[:248]) and
                 f["session"] not in self.sessions.values(), "handshake mismatch")
            for role, nft in (("initiator", a), ("responder", b)):
                need(f[role] == nft and f[role+"_epoch"] == 1 and f[role+"_mac"] == mac(nft)
                     and f[role+"_roles"] == self.state.nodes[nft].roles, "handshake roles")
            self.sessions[a, b] = self.sessions[b, a] = f["session"]
        for a, b in ((A, B), (B, A)):
            for relay in (R, S):
                origin = self.get(4, a, relay).fields
                suffix = self.get(4, relay, b).fields
                need(origin["nodes"] == ((a, 1),) and suffix["nodes"] == ((relay, 1), (a, 1)) and
                     suffix["edges"] == ((rule(relay, a), 1),) and
                     suffix["node_signatures"][1:] == origin["node_signatures"], "advertised suffix")

    def packet(self, kind, a, via, b, message, request, probe=False):
        first = self.get(kind, a, via).fields
        need(first["source_owner"] == owner(a) and first["destination_owner"] == owner(b)
             and first["source_epoch"] == first["destination_epoch"] == first["version"] == 1,
             "wrong endpoint binding")
        need(first["path"] == (a, via, b) and first["hop_index"] == 0 and
             first["rule"] == rule(a, b) and first["edges"] == ((rule(a, via), 1), (rule(via, b), 1)),
             "unexpected path")
        need(first["message"] == message and first["request_hash"] == request, "stream record")
        need(first["packet"] not in self.packets, "reused packet identity")
        self.packets.add(first["packet"])
        if not probe:
            second = self.get(kind, via, b).fields
            need(second["immutable"] == first["immutable"] and second["hop_index"] == 1, "relay changed packet")
        return first["packet"].hex()

    def check_totals(self, report):
        need(not self.input.read(1), "frames after withdrawal")
        count = sum(self.counts.values())
        size = sum(self.sizes.values())
        need(report["c99_kinds"] == dict(self.kinds) and report["full_frames"] == count and
             report["ethernet_octets"] == size and report["body_bytes"] == {"full": size-14*count},
             "packet accounting")
        links = {f"ix{a}{b}": [n, self.sizes[a,b], self.counts[b,a], self.sizes[b,a], 0, 0]
                 for (a, b), n in self.counts.items()}
        need(report["link_deltas"] == links, "interface accounting")
        return count


def audit(report, stream):
    source, target = report["source_nft"], report["destination_nft"]
    total = report["bytes"]
    need(type(source) is type(target) is int and (source, target) in ((A, B), (B, A))
         and type(total) is int and total in (8193, 1_000_000),
         "fixture scope")
    need(report["profile"] == PROFILE.hex() and report["resolved_name"] == LABELS[target].decode()
         and report["primary_stopped"] is True and report["links_removed"] is True
         and report["compact"] is False and report["compact_records"] == 0, "test conditions")
    state = public_state(report, source, target)
    transcript = Transcript(stream, state)
    transcript.setup()
    chunks = (total+CHUNK-1)//CHUNK
    failure = 36 if total == 8193 else 3908
    for i, (message, request) in enumerate(verify_endpoints(report, state, source, target, total), 1):
        via = R if i <= failure else S
        packet = transcript.packet(5, source, via, target, message, request)
        if i == failure:
            need(report["dropped_receipt"] == dict(at_chunk=i, message=message.hex(), packet=packet),
                 "wrong loss point")
            via = S
            retry = transcript.packet(5, source, via, target, message, request)
            need(report["alternate_retry"] == dict(message=message.hex(), packet=retry), "wrong retry")
        transcript.packet(6, target, via, source, message, request)
    probe = b"revocation check"
    transcript.packet(5, source, S, target, message_id(probe), digest(probe), probe=True)
    count = transcript.check_totals(report)
    need(report["relay_after_withdrawal"] == "POLICY_DENIED" and
         report["source_after_withdrawal"] == "NO_AUTHORIZED_ROUTE", "reported withdrawal outcome")
    need(report["new_deliveries"] == report["completed_receipts"] == chunks and
         report["duplicates"] == 1 and count == chunks*4 + 23, "delivery totals")
    return dict(frames=count, distinct_chunks=chunks, source=source, payload_bytes=total,
                signed_endpoint_hash=report["source_sha256"], independent_operator_verified=False,
                decrypted=False)


def replay(report_path, capture_path):
    need(report_path.stat().st_size <= 65536 and capture_path.stat().st_size <= 40_000_000, "input size")
    report = json.loads(report_path.read_bytes(), object_pairs_hook=unique)
    with capture_path.open("rb") as stream:
        need(file_digest(stream, "sha256").hexdigest() == report["pcap_sha256"], "PCAP digest")
        stream.seek(0)
        return audit(report, stream)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: replay.py REPORT.json CAPTURE.pcap")
    try:
        print(json.dumps(replay(Path(sys.argv[1]), Path(sys.argv[2])), indent=2))
    except (InvalidSignature, KeyError, ValueError, TypeError, IndexError, OSError, RecursionError) as err:
        sys.exit("invalid fixture " + type(err).__name__)
