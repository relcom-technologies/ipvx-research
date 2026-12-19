"""Audit only the public BOOTSTRAP-009 transcript.

Replay BCP up to the destination's need for a private decryption key.
The public signatures bind the ciphertext, route and signed policy. They
cannot prove plaintext delivery, physical absence of a send, timing or
how the signers recovered. Sink outcomes are consistency checks only.
"""
from contextlib import ExitStack, closing
from pathlib import Path
import sys

from cryptography.exceptions import InvalidSignature

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"bootstrap-008"))
from bodies8 import audit7, verify_initial
from bootstrap import BODY, DOMAIN, Pins, require, validate
from verify_boot import records
from link_record import UPDATE, wrap
from network import EPOCH, mac, registry, rule, snapshot, view
from bcp.core import Core
from bcp.journal import Journal
from bcp.wire import Reject, decode_ethernet, digest


def _frame(encoded):
    require(type(encoded) is str and 120 <= len(encoded) <= 3028, "frame size")
    raw = bytes.fromhex(encoded)
    require(encoded == raw.hex(), "frame encoding")
    return raw


def _registry(source, relay, local, enrollment, first_votes, pcap):
    """Reconstruct the paired PCAP and the relay's four-then-three certificates."""
    pins = audit7.provision.parse(local)
    require(type(enrollment) is bytes and len(enrollment) == 1176, "enrollment")
    require(type(first_votes) is bytes and len(first_votes) == 260
            and first_votes[::65] == bytes(range(1, 5)), "initial votes")
    require(type(pcap) is bytes and len(pcap) == 8013, "paired capture")
    roster = b"".join(pins.witnesses) + b"".join(
        enrollment[i-128:i-64] for i in range(294, 1177, 294))
    rows, frames = audit7.enroll(pins, roster, enrollment)
    # From the capture take only the three successor signatures. Rebuild
    # every byte, including both masks and all signed state, before use.
    updates, _ = records(pcap, 15)
    start = 14 + UPDATE.size
    sig = start + BODY.size + 1
    slots = (2, 3, 4) if source == 1 else (1, 2, 3)
    entries = {s: (first_votes[65*(s-1)+1:65*s], updates[12][sig+i*64:sig+(i+1)*64])
               for i, s in enumerate(slots)}
    expected, _, _, _ = audit7.reconstruct(pins, rows, frames, entries, source)
    require(expected == pcap, "signed state capture")
    first = updates[8][start:start+BODY.size]
    verify_initial(local, DOMAIN+first, first_votes)
    full = first+b"\x0f"+b"".join(first_votes[i+1:i+65] for i in range(0, 260, 65))
    final = updates[12][start:sig+192]
    trust = Pins(pins.profile, 0, pins.start, pins.witnesses)

    def state(statement, direction):
        head = validate(trust, statement)
        snap = snapshot(head, registry(rows, direction), profile=pins.profile,
                        namespace=pins.namespace)
        raw = wrap(relay, UPDATE.pack(b"IXU2", relay, source if direction else 0,
                                      len(statement))+statement+updates[8][sig+192:])
        return snap, raw

    return state(full, None), state(final, [source, 3-source])


def _replay(core, raw, now, refusal=None):
    try:
        decision = core.receive(raw, now=now, monotonic=now-EPOCH, clock_trusted=True)
    except Reject as err:
        require(err.code == refusal, "unexpected BCP refusal: "+err.code)
        return
    require(refusal is None, "missing refusal")
    return decision


def _setup(cores, a, r, b, frames):
    require(type(frames) is list and len(frames) == 10, "setup")
    raw = list(map(_frame, frames))
    nonces = set()
    for i, peer in enumerate((a, b)):
        hello, challenge, confirm = raw[3*i:3*i+3]
        h = _replay(cores[peer], hello, EPOCH)
        require(h.action == "PENDING_CHALLENGE" and h.frame.fields["node"] == r, "hello")
        cores[r].sent_hello(h.frame, 0)
        c = _replay(cores[r], challenge, EPOCH)
        f = c.frame.fields
        require(c.action == "CONFIRM_SESSION" and (f["initiator"], f["responder"]) == (r, peer)
                and f["expires"] == EPOCH+200, "challenge")
        for nonce in (h.frame.fields["nonce"], f["responder_nonce"]):
            require(any(nonce) and nonce not in nonces, "session nonce")
            nonces.add(nonce)
        cores[peer].sent_challenge(c.frame, 0)
        reply = _replay(cores[peer], confirm, EPOCH)
        require(reply.action == "ADMIT_SESSION", "confirmation")
        cores[r].sent_confirm(reply.frame, 0, EPOCH, clock_trusted=True)

    for i, (src, dst) in enumerate(((b, a), (a, b))):
        x = _replay(cores[r], raw[6+2*i], EPOCH)
        y = _replay(cores[dst], raw[7+2*i], EPOCH)
        require(x.action == y.action == "CACHE_ROUTE", "route")
        u, v = x.frame.fields, y.frame.fields
        require(u["path"] == (src,) and v["path"] == (r, src)
                and v["edges"] == ((rule(r, src), 1),)
                and u["node_signatures"] == v["node_signatures"][1:]
                and any(u["nonce"]) and u["nonce"] == v["nonce"] not in nonces
                and u["sequence"] == v["sequence"] == 1
                and u["issued"] == v["issued"] == EPOCH
                and u["expires"] == v["expires"] == EPOCH+30, "route extension")
        nonces.add(u["nonce"])


def _identity(value):
    require(type(value) is str and len(value) == 32, "stream identity")
    identity = bytes.fromhex(value)
    require(any(identity) and value == identity.hex(), "stream encoding")
    return identity


def _traffic(cores, a, r, b, report, final, withdrawn):
    from transfer import ACK, Sender, datagram, message_id
    from bcp.build import receipt_plaintext

    tokens = set()

    def packet(encoded, src, dst, kind, issued, request, *, sequence=2, denied=False):
        raw = _frame(encoded)
        frame = decode_ethernet(raw, cores[r].profile)[2]
        f = frame.fields
        require(frame.kind == kind and f["path"] == (src, r, dst) and f["max_hops"] == 2
                and f["hop_index"] == 0 and f["sequence"] == sequence
                and f["rule"] == rule(src, dst) and f["version"] == 1
                and f["edges"] == ((rule(src, r), 1), (rule(r, dst), 1))
                and (f["issued"], f["expires"]) == (issued, issued+60)
                and f["message"] == message_id(request)
                and f["request_hash"] == digest(request), "packet binding")
        length = len(request)
        if kind == 6:
            ack = ACK.pack(request[8:24], 0)
            length = len(receipt_plaintext(dst, f["message"], f["request_hash"], 2, ack))
        require(len(f["ciphertext"]) == length+16, "ciphertext length")
        for token in (f["packet"], f["enc"]):
            require(any(token) and token not in tokens, "repeated packet or encapsulation")
            tokens.add(token)
        answer = _replay(cores[r], raw, issued, "POLICY_DENIED" if denied else None)
        require(denied or answer.action == "FORWARD", "relay decision")
        return f

    def candidate(encoded, original, now):
        raw = _frame(encoded)
        dst = original["destination"]
        forwarded = decode_ethernet(raw, cores[dst].profile)[2]
        f = forwarded.fields
        require(forwarded.kind == original["traffic"]+5
                and f["immutable"] == original["immutable"] and f["hop_index"] == 1
                and f["sequence"] == 2, "forwarded packet")
        # A hypothetical receive validates the hop and original signature.
        # With public data only, Core must stop before private decryption.
        _replay(cores[dst], raw, now, "STATE_UNAVAILABLE")

    end = EPOCH+4
    identity = _identity(report["stream_id"])
    clear, = Sender(identity, bytes(range(8))).poll(0)
    held = packet(report["ingress"], a, b, 5, EPOCH, clear)
    candidate(report["queued"], held, end)
    outputs = report["outputs"]
    require(type(outputs) is list and len(outputs) == (1 if withdrawn else 2), "sink count")
    if withdrawn:
        # Keep the packet's H1 binding. Only the relay has learned H2.
        core = cores[r]
        core.state = view(core.state.packet, final)
        core.state.check(core.profile, held["checkpoint"], end)
        core.journal.checkpoint(final.checkpoint, True)
        # A stale queue ticket alone establishes only a change of binding.
        # Re-evaluate the exact held path against the signed successor.
        try:
            core.state.authorize_path(held["path"], held["edges"],
                                      connection=(held["rule"], held["version"]),
                                      traffic=held["traffic"], size=len(held["ciphertext"]),
                                      max_hops=held["max_hops"])
        except Reject as err:
            require(err.code == "POLICY_DENIED", "held path rejection")
        else:
            raise ValueError("held path still authorized")
        fresh, reverse = map(_identity, (report["fresh_id"], report["reverse_id"]))
        require(len({identity, fresh, reverse}) == 3, "reused identity")
        packet(report["fresh_ingress"], a, b, 5, end, datagram(fresh, b"after"),
               sequence=3, denied=True)
        other = packet(report["reverse_ingress"], b, a, 5, end, datagram(reverse, b"reverse"))
    else:
        require(outputs[0] == report["queued"], "control output")
        other = packet(report["receipt_ingress"], b, a, 6, end, clear)
    candidate(outputs[-1], other, end)
    return dict(queued_sha256=digest(_frame(report["queued"])).hex(),
                sink_frames=len(outputs), sink_octets=sum(len(_frame(raw)) for raw in outputs))


def audit(source, relay, local, enrollment, first_votes, pcap, result, withdrawn):
    """Check one reported path. The paired capture is a later reference even for controls."""
    require(type(source) is int and source in (1, 2) and type(relay) is int and relay in (3, 4)
            and type(withdrawn) is bool and type(result) is dict, "case")
    try:
        (initial, first_raw), (final, final_raw) = _registry(
            source, relay, local, enrollment, first_votes, pcap)
    except InvalidSignature as exc:
        raise ValueError("public signature") from exc
    fields = dict(source=source, relay=relay, initial=initial.checkpoint.block_hash.hex(),
                  initial_update=first_raw.hex(), queued_at=EPOCH, checked_at=EPOCH+4)
    variable = {"setup", "ingress", "queued", "stream_id", "outputs"}
    if withdrawn:
        fields.update(release="STALE", final=final.checkpoint.block_hash.hex(),
                      update=final_raw.hex(), readdressed=relay != 4, delivered_bytes=0,
                      receipt=None, retry_ticket="NO_TICKET", fresh="POLICY_DENIED", reverse="NEW")
        variable.update(("fresh_id", "reverse_id", "fresh_ingress", "reverse_ingress"))
    else:
        fields.update(release="SENT", delivered_bytes=8, receipt="RECEIPT")
        variable.add("receipt_ingress")
    require(result.keys() == fields.keys() | variable, "report fields")
    for key, value in fields.items():
        require(type(result[key]) is type(value) and result[key] == value, key)
    with ExitStack() as stack:
        cores = {n: Core(initial.profile, n, mac(n), view(initial, initial),
                         stack.enter_context(closing(Journal()))) for n in (source, relay, 3-source)}
        _setup(cores, source, relay, 3-source, result["setup"])
        counts = _traffic(cores, source, relay, 3-source, result, final, withdrawn)
    return dict(source=source, relay=relay, withdrawn=withdrawn, release=fields["release"],
                plaintext_verified=False, **counts)
