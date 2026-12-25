#!/usr/bin/env python3
"""Offline reader for the 91 INTEROP-001 cases (BCP 0.2 frames and NAME-001 names).

Written only from the documents of the input kit. Needs Python 3.13 and the
`cryptography` package (Ed25519, X25519, ChaCha20-Poly1305 primitives).

  python3 -I -B reader.py request.json                 answers on standard output
  python3 -I -B reader.py request.json --why           first failed check per case
  python3 -I -B reader.py --kat rfc9180-reference.json  HPKE known-answer test

"note N" refers to work/notes.md: places where the handout left the rule open.
"""
import copy
import hashlib
import hmac
import json
import sys

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

HELLO, CHALLENGE, CONFIRM, ROUTE, DATA, RECEIPT, ERROR = range(1, 8)
ENDPOINT, ROUTER = 1, 2
ACTIVE = 1
MTU, SKEW, MAX_AGE = 1500, 5, 1800
PACKET_LIFE, ROUTE_LIFE, SESSION_LIFE, PENDING_LIFE = 60, 30, 300, 5
MONOTONIC_NOW = 100
BROADCAST = b"\xff" * 6

# ---------------------------------------------------------------- open readings
# The kit names these codes but never says which condition gives which code.
CIPHERTEXT_HASH_BAD = "AUTH_FAILED"   # note 2: same validation_order step as the source signature
HPKE_OPEN_FAILED = "AUTH_FAILED"      # note 2: AEAD tag; INVALID_PAYLOAD is kept for plaintext values
BAD_LIFETIME = "EXPIRED"              # note 3: lifetime > maximum, or issued_at too far in the future
# note 1: state flags. Order follows failure_order "availability/finality/conflict/age", read
# in parallel with validation_order "authenticated finality source, finalized state, consistency
# and age" and with the snapshot conditions of README 0.2 section 2.
STATE_FLAGS = (
    ("checkpoint_available", True, "STATE_UNAVAILABLE"),
    ("authenticated_state_channel", True, "STATE_UNAVAILABLE"),
    ("chain_identity_matches", True, "STATE_UNAVAILABLE"),
    ("el_synced", True, "STATE_UNAVAILABLE"),
    ("cl_synced", True, "STATE_UNAVAILABLE"),
    ("finality_tag", "finalized", "FINALITY_REQUIRED"),
    ("execution_optimistic", False, "FINALITY_REQUIRED"),
    ("el_cl_execution_hash_match", True, "FINALITY_REQUIRED"),
    ("finalized_conflict", False, "STATE_CONFLICT"),
)


class Reject(Exception):
    def __init__(self, code, why):
        super().__init__(code)
        self.code, self.why = code, why


def need(condition, code, why):
    if not condition:
        raise Reject(code, why)


# ------------------------------------------------------------------ primitives
def sha256(data):
    return hashlib.sha256(data).digest()


def uint(data, offset, size):
    return int.from_bytes(data[offset:offset + size], "big")


def domain(label):
    return b"IPvX-BCP/0.2/" + label.encode("ascii") + b"\0"


def signed_by(node, signature, message):
    if node is None:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(node["sign"]).verify(signature, message)
        return True
    except InvalidSignature:
        return False


def _extract(suite, salt, label, ikm):
    return hmac.new(salt or bytes(32), b"HPKE-v1" + suite + label + ikm, hashlib.sha256).digest()


def _expand(suite, prk, label, info, size):
    info = size.to_bytes(2, "big") + b"HPKE-v1" + suite + label + info
    out = block = b""
    counter = 1
    while len(out) < size:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out, counter = out + block, counter + 1
    return out[:size]


def hpke_open(secret_key, enc, info, aad, ciphertext):
    """RFC 9180 Base, single shot: X25519 / HKDF-SHA256 / ChaCha20-Poly1305."""
    kem, suite = b"KEM\x00\x20", b"HPKE\x00\x20\x00\x01\x00\x03"
    private = X25519PrivateKey.from_private_bytes(secret_key)
    public = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    dh = private.exchange(X25519PublicKey.from_public_bytes(enc))
    shared = _expand(kem, _extract(kem, b"", b"eae_prk", dh), b"shared_secret", enc + public, 32)
    context = (b"\0" + _extract(suite, b"", b"psk_id_hash", b"")
               + _extract(suite, b"", b"info_hash", info))
    secret = _extract(suite, shared, b"secret", b"")
    key = _expand(suite, secret, b"key", context, 32)
    nonce = _expand(suite, secret, b"base_nonce", context, 12)
    return ChaCha20Poly1305(key).decrypt(nonce, ciphertext, aad)


# ----------------------------------------------------------------- local state
def checkpoint_bytes(c):
    return (c["number"].to_bytes(8, "big") + bytes.fromhex(c["block_hash_hex"])
            + bytes.fromhex(c["state_root_hex"]) + c["timestamp"].to_bytes(8, "big"))


class Snapshot:
    """Registry contents at one checkpoint."""

    def __init__(self, checkpoint, fixture, overrides=None):
        o = overrides or {}
        self.checkpoint = checkpoint_bytes(checkpoint)
        self.timestamp = checkpoint["timestamp"]
        self.nodes, self.edges, self.connections = {}, {}, {}
        for n in fixture["nodes"]:
            nft = int(n["nft_hex"], 16)
            n = {**n, **o.get("node_overrides", {}).get(str(nft), {})}
            self.nodes[nft] = {
                "owner": bytes.fromhex(n["owner_hex"]), "epoch": n["key_epoch"],
                "roles": n["roles"], "status": n["status"],
                "sign": bytes.fromhex(n["signing_public_key_hex"]),
                "encrypt": bytes.fromhex(n["encryption_public_key_hex"])}
        for name, table in (("edge", self.edges), ("connection", self.connections)):
            for rule in fixture[name + "s"]:
                key = rule["rule_id_hex"]
                table[bytes.fromhex(key)] = {**rule, **o.get(name + "_overrides", {}).get(key, {})}


class Receiver:
    """Fresh receiver state for one isolated case (INTEROP-001 "Inputs")."""

    def __init__(self, request, case):
        fixture = copy.deepcopy(request["bcp_context"])
        a = case["assumptions"]
        self.me = case["receiver_nft"]
        self.profile = bytes.fromhex(fixture["profile_id_hex"])
        if sha256(bytes.fromhex(fixture["context_hex"])) != self.profile:
            raise SystemExit("profile_id is not the digest of the supplied context")
        self.now = a.get("now", fixture["now"])
        flags = {"checkpoint_available": True, **fixture["finality_assumptions"]}
        self.flags = {k: a.get(k, v) for k, v in flags.items()}
        c = a.get("checkpoint_override", fixture["checkpoint"])
        self.C = Snapshot(c, fixture)
        self.L = Snapshot(a.get("latest_checkpoint", c), fixture, a)
        self.mac = {int(n["nft_hex"], 16): bytes.fromhex(n["mac_hex"]) for n in fixture["nodes"]}
        self.secret = {int(n["nft_hex"], 16): bytes.fromhex(n["public_test_encryption_key_hex"])
                       for n in fixture["nodes"]}
        self.sessions = {}
        for s in fixture["sessions"]:
            sid, transcript = bytes.fromhex(s["session_id_hex"]), bytes.fromhex(s["transcript_hex"])
            if sha256(domain("session") + self.profile + transcript) != sid:
                raise SystemExit("fixture session does not match its transcript")
            self.sessions[sid] = {
                "ends": {s["initiator_nft"], s["responder_nft"]}, "expires": s["expires_at"],
                "mono_expires": MONOTONIC_NOW + SESSION_LIFE,
                "floor": a.get("last_link_sequence", s.get("last_link_sequence", 0))}
        # The initiator (NFT 1) remembers its HELLO, the responder (NFT 3) its CHALLENGE. note 9
        self.pending_hello = bytes.fromhex(request["pending_hello"])
        self.pending_challenge = bytes.fromhex(request["pending_challenge"])
        self.outbox = {}
        for m in fixture["initial_requester_outbox"]:
            key = (m["requester_nft"], m["responder_nft"], bytes.fromhex(m["message_id_hex"]))
            self.outbox[key] = {"request_hash": bytes.fromhex(m["request_hash_hex"]),
                                "phase": a.get("previous_receipt_phase", m["last_receipt_phase"]),
                                "result_hash": None}
        self.stored_request_hash = a.get("stored_request_hash_hex")

    # ----------------------------------------------------------- entry point
    def receive(self, ethernet):
        self.eth_dst, self.eth_src = ethernet[:6], ethernet[6:12]
        need(ethernet[12:14] == b"\x88\xb5", "MALFORMED_HEADER", "EtherType is not 88b5")
        p = ethernet[14:]
        self.framing(p)
        self.hd, self.body, kind = p[:44], p[44:], p[6]
        return {HELLO: self.hello, CHALLENGE: self.challenge, CONFIRM: self.confirm,
                ROUTE: self.route}.get(kind, self.routed)()

    # --------------------------------------------- framing_precedence, items 1-8
    def framing(self, p):
        need(len(p) >= 44 and p[:4] == b"BCP0", "MALFORMED_HEADER", "short payload or bad magic")
        kind, body = p[6], p[44:]
        need(p[4] == 0 and p[5] == 2 and HELLO <= kind <= ERROR, "UNSUPPORTED_VERSION",
             f"version {p[4]}.{p[5]} kind {kind}")
        declared = uint(p, 8, 2)
        need(len(p) <= MTU and declared <= MTU, "PACKET_TOO_LARGE", f"{len(p)} octets")
        need(declared == len(p), "MALFORMED_HEADER", f"declared {declared}, actual {len(p)}")
        reserved = p[7:8] + p[10:12]
        if kind == HELLO:
            reserved += body[153:154]
        elif kind in (CHALLENGE, CONFIRM):
            reserved += body[238:240]
        elif kind == ROUTE:
            reserved += body[169:172]
        else:
            reserved += body[355:356] + body[358:360]
            if len(body) >= 568:                      # the hop envelope is always the tail
                reserved += body[-208:][41:48]
        need(not any(reserved), "NONCANONICAL", "nonzero flags or reserved field")
        need(p[12:44] == self.profile, "PROFILE_MISMATCH", "profile_id")
        if kind == HELLO:
            fits = len(body) == 224
        elif kind in (CHALLENGE, CONFIRM):
            fits = len(body) == 344
        elif kind == ROUTE:
            fits = len(body) >= 196 and len(p) == 240 + 144 * body[168]
        else:
            fits = (len(body) >= 656 and uint(body, 356, 2) >= 16
                    and len(p) == 700 + 72 * body[354] + uint(body, 356, 2))
        need(fits, "MALFORMED_HEADER", "body length does not fit the layout")
        if kind == ROUTE:
            count = body[168]
            need(1 <= count <= 8, "ROUTE_INVALID", f"path count {count}")
            path = [uint(body, 172 + 40 * i, 32) for i in range(count)]
            need(len(set(path)) == count, "ROUTE_INVALID", "duplicate NFT in path")
        elif kind >= DATA:
            count, hop = body[354], body[-208:]
            need(2 <= count <= 8, "ROUTE_INVALID", f"path count {count}")
            path = [uint(body, 360 + 32 * i, 32) for i in range(count)]
            need(len(set(path)) == count, "ROUTE_INVALID", "duplicate NFT in path")
            need(path[0] == uint(body, 100, 32) and path[-1] == uint(body, 152, 32),
                 "ROUTE_INVALID", "path ends differ from source and destination")
            i = hop[40]
            need(i < count - 1, "ROUTE_INVALID", f"hop index {i} with {count} path nodes")
            need(uint(hop, 80, 32) == path[i] and uint(hop, 112, 32) == path[i + 1],
                 "ROUTE_INVALID", "hop sender or next differs from the path")
            need(count - 1 <= body[352] <= 7, "ROUTE_INVALID", "max_hops")          # note 11
            need(body[353] == kind - DATA, "NONCANONICAL", "traffic class")         # note 11

    # ----------------------------------------------------------- shared checks
    def link(self, sid, sequence, sender, unicast=True):
        s = self.sessions.get(sid)
        need(s is not None and s["ends"] == {sender, self.me}, "AUTH_FAILED",
             "session does not belong to this hop")
        need(self.eth_src == self.mac[sender] and self.eth_dst == self.mac[self.me],
             "AUTH_FAILED", "Ethernet addresses differ from the session")
        need(sequence > s["floor"], "SESSION_REPLAY", f"sequence {sequence}, floor {s['floor']}")
        return s

    def clock(self, issued=None, expires=None, maximum=None, session=None):
        need(self.flags["clock_trusted"], "TIME_UNTRUSTED", "clock")
        if issued is not None:
            need(self.now <= expires, "EXPIRED", f"now {self.now} > expires {expires}")
            need(0 < expires - issued <= maximum, BAD_LIFETIME, f"lifetime {expires - issued} s")
            need(issued <= self.now + SKEW, BAD_LIFETIME, f"issued {issued - self.now} s ahead")
        if session is not None:
            need(self.now <= session["expires"] and MONOTONIC_NOW < session["mono_expires"],
                 "EXPIRED", "session expired")

    def state(self, claimed):
        for flag, wanted, code in STATE_FLAGS:
            need(self.flags[flag] == wanted, code, f"{flag}={self.flags[flag]}")
        need(claimed == self.C.checkpoint, "STATE_UNAVAILABLE", "no snapshot for this checkpoint")
        for name, snapshot in (("C", self.C), ("L", self.L)):
            for n in snapshot.nodes.values():
                valid = n["status"] in (0, 1, 2) and (n["status"] != ACTIVE or (
                    n["roles"] in (1, 2, 3) and any(n["sign"]) and any(n["encrypt"])))
                need(valid, "STATE_UNAVAILABLE", f"unknown registry value in {name}")
            need(snapshot.timestamp <= self.now + SKEW, "STATE_UNAVAILABLE", f"{name} in the future")
            need(self.now - snapshot.timestamp <= MAX_AGE, "STATE_STALE",
                 f"{name} is {self.now - snapshot.timestamp} s old")

    def node(self, nft, epoch, owner=None):
        """Key and owner must hold at C and still hold at L."""
        for name, snapshot in (("C", self.C), ("L", self.L)):
            n = snapshot.nodes.get(nft)
            need(n is not None and n["status"] == ACTIVE, "KEY_REVOKED", f"node {nft} inactive in {name}")
            need(n["epoch"] == epoch, "KEY_REVOKED", f"node {nft} epoch in {name}")
            need(owner is None or n["owner"] == owner, "KEY_REVOKED", f"node {nft} owner in {name}")

    def roles(self, nft, wanted=None, exact=None):
        for snapshot in (self.C, self.L):
            have = snapshot.nodes[nft]["roles"]
            need((wanted is None or have & wanted) and (exact is None or have == exact),
                 "POLICY_DENIED", f"node {nft} roles {have}")

    def edge(self, rule_id, version, a, b, bit=None, size=None, connection=None):
        for name, s in (("C", self.C), ("L", self.L)):
            e = s.edges.get(rule_id)
            ok = (e is not None and e["status"] == ACTIVE and version in (None, e["version"])
                  and (e["from_nft"], e["to_nft"]) == (a, b)
                  and e["from_epoch"] == s.nodes[a]["epoch"] and e["to_epoch"] == s.nodes[b]["epoch"]
                  and (bit is None or e["traffic_mask"] & bit)
                  and (size is None or size <= e["max_ciphertext"])
                  and (connection is None
                       or rule_id.hex() in s.connections[connection]["allowed_edges_hex"]))
            need(ok, "POLICY_DENIED", f"edge {a}->{b} in {name}")

    def transit_both_ways(self, a, b):
        for x, y in ((a, b), (b, a)):
            found = [r for r, e in self.C.edges.items()
                     if (e["from_nft"], e["to_nft"]) == (x, y) and e["status"] == ACTIVE]
            need(found, "POLICY_DENIED", f"no edge {x}->{y}")
            self.edge(found[0], None, x, y)

    # ------------------------------------------------------ session formation
    def hello(self):
        b = self.body
        nft = uint(b, 0, 32)
        need(nft != self.me and b[154:160] == self.eth_src and self.eth_dst == BROADCAST,
             "AUTH_FAILED", "HELLO addresses")
        need(signed_by(self.C.nodes.get(nft), b[160:224], domain("hello") + self.hd + b[:160]),
             "AUTH_FAILED", "HELLO signature")
        self.clock()
        self.state(b[72:152])
        self.node(nft, uint(b, 32, 8))
        self.roles(nft, exact=b[152])
        self.transit_both_ways(nft, self.me)
        return "PENDING_CHALLENGE"

    def transcript(self, label, signer):
        t, sid, signature = self.body[:248], self.body[248:280], self.body[280:344]
        initiator, responder = uint(t, 0, 32), uint(t, 32, 32)
        need(initiator != responder and t[144:150] != t[150:156], "AUTH_FAILED", "same peer twice")
        peer = initiator if self.me == responder else responder
        need(self.me in (initiator, responder) and self.eth_dst == self.mac[self.me]
             and self.eth_src == (t[144:150] if peer == initiator else t[150:156]),
             "AUTH_FAILED", "handshake addresses")
        need(sha256(domain("session") + self.profile + t) == sid, "AUTH_FAILED", "session id")
        need(signed_by(self.C.nodes.get(signer(initiator, responder)), signature,
                       domain(label) + self.hd + t + sid), "AUTH_FAILED", label + " signature")
        return t, initiator, responder

    def admit(self, t, initiator, responder):
        self.clock()
        expires = uint(t, 240, 8)
        need(self.now < expires <= self.now + SESSION_LIFE, BAD_LIFETIME, "session lifetime")
        self.state(t[156:236])
        self.node(initiator, uint(t, 64, 8))
        self.node(responder, uint(t, 72, 8))
        self.roles(initiator, exact=t[236])
        self.roles(responder, exact=t[237])
        self.transit_both_ways(initiator, responder)

    def challenge(self):
        t, initiator, responder = self.transcript("challenge", lambda i, r: r)
        h = self.pending_hello[44:]
        mine = (h[0:32], h[32:40], h[40:72], h[154:160], h[72:152], h[152:153])
        need(initiator == self.me and mine == (t[0:32], t[64:72], t[80:112], t[144:150],
                                               t[156:236], t[236:237]),
             "AUTH_FAILED", "no pending HELLO for this CHALLENGE")
        self.admit(t, initiator, responder)
        return "CONFIRM_SESSION"

    def confirm(self):
        t, initiator, responder = self.transcript("confirm", lambda i, r: i)
        need(responder == self.me and t == self.pending_challenge[44:292],
             "AUTH_FAILED", "no pending CHALLENGE for this CONFIRM")
        self.admit(t, initiator, responder)
        return "ADMIT_SESSION"

    # ------------------------------------------------------------------ ROUTE
    def route(self):
        b = self.body
        count = b[168]
        nodes = [b[172 + 40 * i:212 + 40 * i] for i in range(count)]
        at = 172 + 40 * count
        edges = [b[at + 40 * i:at + 40 * i + 40] for i in range(count - 1)]
        at += 40 * (count - 1)
        signatures = [b[at + 64 * i:at + 64 * i + 64] for i in range(count)]
        path = [uint(n, 0, 32) for n in nodes]
        session = self.link(b[:32], uint(b, 32, 8), path[0])
        need(signed_by(self.C.nodes.get(path[0]), b[-64:], domain("route-link") + self.hd + b[:-64]),
             "AUTH_FAILED", "ROUTE link signature")
        for i in range(count):
            message = (domain("route-node") + self.profile + b[40:168] + bytes([count - i])
                       + b"".join(nodes[i:]) + b"".join(edges[i:]))
            need(signed_by(self.C.nodes.get(path[i]), signatures[i], message),
                 "AUTH_FAILED", f"ROUTE node signature {i}")
        self.clock(uint(b, 152, 8), uint(b, 160, 8), ROUTE_LIFE, session)
        self.state(b[40:120])
        need(self.me not in path, "ROUTE_INVALID", "receiver is already in the path")
        for i, nft in enumerate(path):
            self.node(nft, uint(nodes[i], 32, 8))
        for i, nft in enumerate(path):
            self.roles(nft, wanted=ENDPOINT if i == count - 1 else ROUTER)          # note 11
        for i, e in enumerate(edges):
            self.edge(e[:32], uint(e, 32, 8), path[i], path[i + 1])
        return "CACHE_ROUTE"

    # --------------------------------------------------- DATA, RECEIPT, ERROR
    def routed(self):
        b, kind = self.body, self.hd[6]
        core, hop, immutable = b[:360], b[-208:], b[:-208]
        count, size = core[354], uint(core, 356, 2)
        path_end = 360 + 32 * count
        edge_end = path_end + 40 * (count - 1)
        path = [uint(b, 360 + 32 * i, 32) for i in range(count)]
        edges = [b[path_end + 40 * i:path_end + 40 * i + 40] for i in range(count - 1)]
        enc, payload_hash = b[edge_end:edge_end + 32], b[edge_end + 32:edge_end + 64]
        ciphertext = b[edge_end + 64:edge_end + 64 + size]
        source, destination, sender = path[0], path[-1], path[hop[40]]
        # session, sequence floor, hop signature
        session = self.link(hop[:32], uint(hop, 32, 8), sender)
        need(path[hop[40] + 1] == self.me, "ROUTE_INVALID", "hop is addressed to another node")
        need(signed_by(self.C.nodes.get(sender), hop[144:], domain("hop") + self.hd + hop[:144]),
             "AUTH_FAILED", "hop signature")
        # immutable hash, source signature, ciphertext hash
        need(sha256(immutable) == hop[48:80], "AUTH_FAILED", "immutable hash")
        need(signed_by(self.C.nodes.get(source), immutable[-64:],
                       domain("packet") + self.hd + immutable[:-64]), "AUTH_FAILED", "source signature")
        need(sha256(ciphertext) == payload_hash, CIPHERTEXT_HASH_BAD, "ciphertext hash")
        # clock, state
        self.clock(uint(core, 336, 8), uint(core, 344, 8), PACKET_LIFE, session)
        self.state(core[:80])
        # keys and owners first, then policy
        self.node(source, uint(core, 224, 8), core[80:100])
        self.node(destination, uint(core, 232, 8), core[132:152])
        for nft in path[1:-1]:
            self.node(nft, self.C.nodes[nft]["epoch"] if nft in self.C.nodes else None)
        self.roles(source, wanted=ENDPOINT)
        self.roles(destination, wanted=ENDPOINT)
        for nft in path[1:-1]:
            self.roles(nft, wanted=ROUTER)
        rule, bit = core[184:216], 1 << core[353]
        for name, s in (("C", self.C), ("L", self.L)):
            c = s.connections.get(rule)
            ok = (c is not None and c["status"] == ACTIVE and c["version"] == uint(core, 216, 8)
                  and (c["source_nft"], c["destination_nft"]) == (source, destination)
                  and c["source_epoch"] == s.nodes[source]["epoch"]
                  and c["destination_epoch"] == s.nodes[destination]["epoch"]
                  and c["traffic_mask"] & bit and count - 1 <= c["max_hops"]
                  and size <= c["max_ciphertext"])
            need(ok, "POLICY_DENIED", f"connection {source}->{destination} in {name}")
        for i, e in enumerate(edges):
            self.edge(e[:32], uint(e, 32, 8), path[i], path[i + 1], bit, size, rule)
        if self.me != destination:
            return "FORWARD"                                                        # note 8
        # destination only
        info = domain("hpke-info") + self.hd + b[:edge_end]
        try:
            plaintext = hpke_open(self.secret[self.me], enc, info, b"", ciphertext)
        except (InvalidTag, ValueError):
            raise Reject(HPKE_OPEN_FAILED, "HPKE open") from None
        if kind == DATA:
            need(sha256(plaintext) == core[304:336], "INVALID_PAYLOAD", "request hash of the plaintext")
            need(self.stored_request_hash in (None, core[304:336].hex()), "MESSAGE_CONFLICT",
                 "same message id, other request hash")
        else:
            self.reply(kind, plaintext, core, source)
        return "DELIVER"

    def reply(self, kind, t, core, responder):
        bad = "INVALID_PAYLOAD"
        need(len(t) >= 138 if kind == RECEIPT else len(t) == 100, bad, "plaintext length")
        need(uint(t, 0, 32) == self.me and t[32:64] == core[240:272] and t[64:96] == core[304:336],
             bad, "original request linkage")
        if kind == RECEIPT:
            phase, result = t[96], t[138:]
            need(phase in (1, 2) and not any(t[97:104]), bad, "phase or reserved field")
            need(uint(t, 104, 2) == len(result) and sha256(result) == t[106:138], bad, "result")
            need(phase == 2 or not result, bad, "ACCEPTED carries a result")
        else:
            need(1 <= uint(t, 96, 2) <= 20 and not any(t[98:100]), bad, "error code")
        m = self.outbox.get((self.me, responder, t[32:64]))
        need(m is not None, "UNKNOWN", "no such request in the outbox")
        need(m["request_hash"] == t[64:96], "MESSAGE_CONFLICT", "request hash differs from the outbox")
        if kind == RECEIPT and m["phase"] == 2 and t[96] == 2 and m["result_hash"] is not None:
            need(m["result_hash"] == t[106:138], "MESSAGE_CONFLICT", "completed result changed")


# -------------------------------------------------------------------- NAME-001
EMPTY = [sha256(b"\x02")]
for _ in range(256):
    EMPTY.append(sha256(b"\x01" + EMPTY[-1] + EMPTY[-1]))
LABEL = frozenset(b"abcdefghijklmnopqrstuvwxyz0123456789-")


def good_name(name):
    return 1 <= len(name) <= 253 and all(
        1 <= len(x) <= 63 and set(x) <= LABEL and x[:1] != b"-" and x[-1:] != b"-"
        for x in name.split(b"."))


def resolve(case):
    name, proof = bytes.fromhex(case["name"]), bytes.fromhex(case["proof"])
    now, header = case["now"], case["header"]
    need(case["trusted"] is True, "TIME_UNTRUSTED", "input is not trusted")
    need(header <= now + SKEW, "TIME_UNTRUSTED", f"header {header - now} s in the future")
    need(now - header <= MAX_AGE, "STATE_STALE", f"header {now - header} s old")
    need(good_name(name), "BAD_NAME", repr(name))
    need(len(proof) >= 34 and proof[0] == 1 and proof[1] in (0, 1), "BAD_PROOF", "version or presence")
    bitmap, at = uint(proof, 2, 32), 34
    record = None
    if proof[1]:
        record, at = proof[34:118], 118
    need(len(proof) == at + 32 * bitmap.bit_count(), "BAD_PROOF", "length")
    key = sha256(b"IPvX/NAME-001/key\0" + bytes.fromhex(case["profile"])
                 + bytes.fromhex(case["registry"]) + name)
    value, path = EMPTY[0] if record is None else sha256(b"\0" + key + record), uint(key, 0, 32)
    for i in range(256):
        sibling = EMPTY[i]
        if bitmap >> i & 1:
            sibling, at = proof[at:at + 32], at + 32
            need(sibling != EMPTY[i], "BAD_PROOF", f"explicit empty sibling at level {i}")
        value = sha256(b"\x01" + (sibling + value if path >> i & 1 else value + sibling))
    need(value == bytes.fromhex(case["root"]), "ROOT_MISMATCH", "computed root")
    need(record is not None, "ABSENT", "proven absence")
    serial, start, end, nft = uint(record, 0, 8), uint(record, 8, 8), uint(record, 16, 8), record[24:56]
    owner, epoch = record[56:76], uint(record, 76, 8)
    need(serial and start and end and any(nft) and any(owner) and epoch, "BAD_RECORD", "zero field")
    need(start <= now < end, "EXPIRED", f"now {now} outside [{start}, {end})")
    node = case["node"]
    need(node is not None, "UNAVAILABLE", "no current node data")
    need(node["active"] is True and node["nft"] == nft.hex() and node["owner"] == owner.hex()
         and node["epoch"] == epoch, "NODE_CHANGED", "node differs from the record")
    return record.hex()


# ------------------------------------------------------------------------ main
def answer(request, case):
    """Returns (answer object, first failed check)."""
    why = ""
    if case["kind"] == "BCP":
        try:
            code, action = "ACCEPT", Receiver(request, case).receive(bytes.fromhex(case["ethernet"]))
        except Reject as r:
            code, action, why = r.code, "LOCAL_REJECT_NO_APPLICATION_EXECUTION", r.why
        return {"id": case["id"], "code": code, "action": action}, why
    try:
        code, record = "FOUND", resolve(case)
    except Reject as r:
        code, record, why = r.code, "", r.why
    return {"id": case["id"], "code": code, "record": record}, why


def kat(path):
    with open(path, encoding="utf-8") as f:
        v = json.load(f)["selected"]
    e = v["encryption_sequence_0"]
    x = {k: bytes.fromhex(s) for k, s in (("sk", v["skRm"]), ("enc", v["enc"]), ("info", v["info"]),
                                          ("aad", e["aad"]), ("ct", e["ct"]), ("pt", e["pt"]))}
    if hpke_open(x["sk"], x["enc"], x["info"], x["aad"], x["ct"]) != x["pt"]:
        raise SystemExit("HPKE known answer differs")
    print("HPKE known answer matches")


def main(argv):
    if len(argv) == 3 and argv[1] == "--kat":
        return kat(argv[2])
    if len(argv) not in (2, 3) or argv[2:] not in ([], ["--why"]):
        raise SystemExit(__doc__)
    with open(argv[1], "rb") as f:
        raw = f.read()
    request = json.loads(raw)
    results = [answer(request, case) for case in request["cases"]]
    if argv[2:]:
        for a, why in results:
            print(a["id"], a["code"], a.get("action", a.get("record")), "|", why)
    else:
        out = {"request_sha256": hashlib.sha256(raw).hexdigest(), "answers": [a for a, _ in results]}
        sys.stdout.write(json.dumps(out, indent=2) + "\n")


if __name__ == "__main__":
    main(sys.argv)
