"""Replay a STACK-013 Ethernet trace against the public case 32 keys, offline."""
from contextlib import ExitStack, closing
import json
from pathlib import Path
import sys

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT/name) for name in ("stack-012", "interop-004", "bootstrap-002")]
from relay_fixture import A, B, S, EPOCH, check, mac, seed, signing
from check_port import DIGEST
from verify_boot import records
from rotate import plan, initial_view, certificate, successor_view
from network import registry, snapshot, view, rule
from transfer import datagram, message_id
from bcp import build
from bcp.core import Core, HPKE
from bcp.journal import Journal
from bcp.wire import digest, ethernet, hpke_info

PATTERNS = {
    "install-before": "iio", "install-after": "iio",
    "conflict-before": "ioiiii", "conflict-after": "ioiiii",
    "same-head": "iio", "missing": "ii", "expired": "ii", "limit": "io", "late": "i",
}
SETUP = EPOCH+10


def active():
    raw = (ROOT/"interop-004"/"cases.json").read_bytes()
    check(digest(raw).hex() == DIGEST, "fixture digest")
    row = json.loads(raw)["cases"][31]
    check((row["id"], row["slot"]) == (32, S), "fixture slot")
    p = plan(bytes.fromhex(row["local"]), bytes.fromhex(row["policy"]), S)
    first = initial_view(p, bytes.fromhex(row["old"]), row["commissioned"])
    change = certificate(p, first, bytes.fromhex(row["events"][1]["proof"]))
    second = successor_view(p, first, change, bytes.fromhex(row["events"][0]["successor"]), SETUP)
    pairs = [[pair[:32].hex(), pair[32:].hex()] for pair in second.roster]
    return snapshot(second.head, registry(pairs), profile=p.local.profile, namespace=p.local.namespace)


def receive(receiver, raw, source, kind, now=SETUP):
    check(raw[6:12] == mac(source) and raw[20] == kind, "link or kind")
    return receiver.receive(raw, now=now, monotonic=now-EPOCH, clock_trusted=True)


def establish(cores, frames):
    nonces, sessions = set(), {}
    for i, peer in enumerate((A, B)):
        hello, challenge, confirm = frames[3*i:3*i+3]
        h = receive(cores[peer], hello, S, 1).frame
        cores[S].sent_hello(h, SETUP-EPOCH)
        c = receive(cores[S], challenge, peer, 2).frame
        cores[peer].sent_challenge(c, SETUP-EPOCH)
        f = c.fields
        check((f["initiator"], f["responder"], f["expires"]) == (S, peer, SETUP+200),
              "session endpoints or lifetime")
        for nonce in (h.fields["nonce"], f["responder_nonce"]):
            check(any(nonce) and nonce not in nonces, "session nonce")
            nonces.add(nonce)
        reply = receive(cores[peer], confirm, S, 3).frame
        cores[S].sent_confirm(reply, SETUP-EPOCH, SETUP, clock_trusted=True)
        sessions[peer] = f["session"]

    origin = receive(cores[S], frames[6], B, 4).frame.fields
    route = receive(cores[A], frames[7], S, 4).frame.fields
    check(origin["path"] == (B,) and route["path"] == (S, B)
          and route["edges"] == ((rule(S, B), 1),)
          and origin["node_signatures"] == route["node_signatures"][1:]
          and any(origin["nonce"]) and origin["nonce"] == route["nonce"] not in nonces
          and origin["sequence"] == route["sequence"] == 1
          and origin["issued"] == route["issued"] == SETUP
          and origin["expires"] == route["expires"] == SETUP+30, "route extension")
    return sessions


def plaintext(frame, key):
    # The fixture publishes B's synthetic key, including for DATA that
    # had no egress. This check is independent of the relay's decision.
    f = frame.fields
    try:
        clear = HPKE.decrypt(f["enc"]+f["ciphertext"], key, info=hpke_info(frame))
    except InvalidTag as exc:
        raise ValueError("DATA authentication") from exc
    check(clear == datagram(clear[8:24], b"STACK-012") and digest(clear) == f["request_hash"]
          and message_id(clear) == f["message"], "fixture datagram")
    return clear


def verify_packets(data: bytes, case: str) -> list[bytes]:
    """Use capture times for ordering and the scenario clock for signed lifetimes."""
    check(type(data) is bytes and type(case) is str and case in PATTERNS, "capture or case")
    pattern = PATTERNS[case]
    frames, stamps = records(data, 8+len(pattern))
    check(all(a < b for a, b in zip(stamps, stamps[1:])), "capture time")
    state = active()
    key = X25519PrivateKey.from_private_bytes(seed(b"encryption", B))
    with ExitStack() as stack:
        cores = {n: Core(state.profile, n, mac(n), view(state, state), stack.enter_context(closing(Journal())),
                         decryption_key=key if n == B else None) for n in (A, B, S)}
        sessions = establish(cores, frames)
        seen = set()
        index = 0
        for direction, raw in zip(pattern, frames[8:], strict=True):
            if direction == "i":
                index += 1
                issued = SETUP+int((case.startswith("conflict-") and index > 2)
                                   or (case == "same-head" and index == 2))
                incoming = receive(cores[S], raw, A, 5, issued)
                frame = incoming.frame
                f = frame.fields
                check(incoming.action == "FORWARD" and f["sequence"] == index and f["hop_index"] == 0
                      and f["path"] == (A, S, B) and f["max_hops"] == 2 and f["rule"] == rule(A, B)
                      and f["edges"] == ((rule(A, S), 1), (rule(S, B), 1))
                      and (f["issued"], f["expires"]) == (issued, issued+60), "DATA path or time")
                clear = plaintext(frame, key)
                for token in (f["packet"], f["message"], f["enc"]):
                    check(any(token) and token not in seen, "repeated DATA")
                    seen.add(token)
            else:
                # A stale ticket in same-head consumed sequence one.
                seq = 2 if case == "same-head" else 1
                forwarded = build.rewrap(frame, sessions[B], seq, 1, signing(b"device")[S-1])
                check(raw == ethernet(mac(B), mac(S), forwarded.encode()), "forwarding pair")
                delivered = receive(cores[B], raw, S, 5, SETUP+60 if case == "limit" else issued)
                check(delivered.action == "DELIVER" and delivered.disposition == "NEW"
                      and delivered.plaintext == clear, "destination")
    return frames
