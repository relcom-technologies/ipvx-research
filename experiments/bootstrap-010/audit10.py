"""Public packet evidence only. The caller checks the scenario and event schedule.

The wire timestamps are in seconds. Millisecond observations, sink calls and
decryption are harness claims. A valid replay only establishes consistency
with the signed frames and the supplied test pins.
"""
from contextlib import ExitStack, closing
from pathlib import Path
import sys

from cryptography.exceptions import InvalidSignature

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"bootstrap-009"))
from packet_audit9 import _frame, _identity, _registry, _replay, _setup, _traffic
from bootstrap import require
from verify_boot import records
from network import EPOCH, mac, rule, view
from transfer import datagram, message_id
from bcp.core import Core
from bcp.journal import Journal
from bcp.wire import decode_ethernet, digest


def _post_receipt(cores, a, r, b, report, final):
    """Both directions now start at sequence three because a receipt passed."""
    now = EPOCH+4
    relay = cores[r]
    relay.state = view(relay.state.packet, final)
    relay.state.check(relay.profile, relay.state.packet.checkpoint, now)
    relay.journal.checkpoint(final.checkpoint, True)
    ids = [_identity(report[k]) for k in ("stream_id", "fresh_id", "reverse_id")]
    require(len(set(ids)) == 3, "reused identity")
    tokens = set()
    for key in ("ingress", "receipt_ingress", "fresh_ingress", "reverse_ingress"):
        frame = decode_ethernet(_frame(report[key]), relay.profile)[2]
        for field in ("packet", "enc"):
            token = frame.fields.get(field)
            require(token and any(token) and token not in tokens, "repeated packet or encapsulation")
            tokens.add(token)

    def verify_ingress(key, src, dst, payload, denied):
        raw = _frame(report[key])
        frame = decode_ethernet(raw, relay.profile)[2]
        f = frame.fields
        require(frame.kind == 5 and f["sequence"] == 3 and f["hop_index"] == 0
                and f["path"] == (src, r, dst) and f["max_hops"] == 2
                and f["rule"] == rule(src, dst) and f["version"] == 1
                and f["edges"] == ((rule(src, r), 1), (rule(r, dst), 1))
                and (f["issued"], f["expires"]) == (now, now+60)
                and f["message"] == message_id(payload)
                and f["request_hash"] == digest(payload)
                and len(f["ciphertext"]) == len(payload)+16, "datagram binding")
        decision = _replay(relay, raw, now, "POLICY_DENIED" if denied else None)
        require(denied or decision.action == "FORWARD", "reverse decision")
        return f

    verify_ingress("fresh_ingress", a, b, datagram(ids[1], b"after"), True)
    reverse = verify_ingress("reverse_ingress", b, a, datagram(ids[2], b"reverse"), False)
    raw = _frame(report["outputs"][-1])
    out = decode_ethernet(raw, relay.profile)[2]
    require(out.kind == 5 and out.fields["sequence"] == 3 and out.fields["hop_index"] == 1
            and out.fields["immutable"] == reverse["immutable"], "reverse egress")
    # Public replay ends before private decryption at the receiving node.
    _replay(cores[a], raw, now, "STATE_UNAVAILABLE")


def _updates(events, initial, final):
    """Check bytes and declared outcomes. The caller separately replays the guard."""
    require(type(events) is list and len(events) in (2, 3), "update count")
    for event in events:
        require(type(event) is dict and event.keys() == {"ms", "frame", "outcome"}
                and type(event["ms"]) is int, "update event")
    if len(events) == 3:
        event = events[0]
        require((event["ms"], _frame(event["frame"]), event["outcome"]) in (
            (4000, final, "INSTALLED"), (4000, final[:-1], "support length"),
            (4100, initial, "INSTALLED")), "pre-release update")
    require(events[-2:] == [dict(ms=4750, frame=final.hex(), outcome="INSTALLED"),
                            dict(ms=4750, frame=initial.hex(), outcome="rollback")],
            "repair and rollback")


def audit(local, pcap, initial_votes, log):
    """Check all public frames and their bindings against the supplied test pins."""
    require(type(log) is dict and type(log.get("source")) is int and log["source"] in (1, 2)
            and type(log.get("relay")) is int and log["relay"] in (3, 4), "trial path")
    a, r = log["source"], log["relay"]
    b = 3-a
    require(type(pcap) is bytes and len(pcap) == 8013, "paired capture")
    raw, _ = records(pcap, 15)
    try:
        (initial, first), (final, last) = _registry(
            a, r, local, b"".join(raw[:8]), initial_votes, pcap)
    except InvalidSignature as exc:
        raise ValueError("public signature") from exc
    require(log.get("release") in ("SENT", "STALE", "UNAVAILABLE", "EXPIRED"), "release")
    sent = log["release"] == "SENT"
    fixed = dict(initial=initial.checkpoint.block_hash.hex(), initial_update=first.hex(),
                 final=final.checkpoint.block_hash.hex(), queued_at=EPOCH, checked_at=EPOCH+4,
                 delivered_bytes=8 if sent else 0, receipt="RECEIPT" if sent else None,
                 retry_ticket="NO_TICKET", fresh="POLICY_DENIED", reverse="NEW", after_ms=4750)
    variable = {"source", "relay", "release", "release_ms", "setup", "ingress", "queued",
                "stream_id", "fresh_id", "reverse_id", "fresh_ingress", "reverse_ingress",
                "updates", "outputs"}
    if sent:
        variable.add("receipt_ingress")
    require(log.keys() == variable | fixed.keys(), "path fields")
    for key, value in fixed.items():
        require(type(log[key]) is type(value) and log[key] == value, key)
    require(type(log["release_ms"]) is int and log["release_ms"] in (4499, 4500, 4501),
            "release time")
    _updates(log["updates"], first, last)
    outputs = log["outputs"]
    require(type(outputs) is list and len(outputs) == (3 if sent else 1), "output count")
    with ExitStack() as stack:
        cores = {n: Core(initial.profile, n, mac(n), view(initial, initial),
                         stack.enter_context(closing(Journal()))) for n in (a, r, b)}
        _setup(cores, a, r, b, log["setup"])
        # A refused ticket follows the BOOTSTRAP-009 withdrawal replay.
        # A completed receipt consumes one extra sequence in the return direction.
        if sent:
            _traffic(cores, a, r, b, dict(log, outputs=outputs[:2]), final, False)
            _post_receipt(cores, a, r, b, log, final)
        else:
            _traffic(cores, a, r, b, log, final, True)
    return dict(queued_sha256=digest(_frame(log["queued"])).hex(),
                sink_frames=len(outputs), sink_octets=sum(len(_frame(raw)) for raw in outputs),
                plaintext_verified=False)
