"""Replay CONTENT-001 Ethernet records against the public D2 fixture offline."""
from contextlib import ExitStack, closing
from pathlib import Path
import sys

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

# Keep STACK-001's exercise.py out of the controller's import search path.
_saved_path = sys.path[:]
try:
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent/"stack-013"))
    from packet_check import A, B, S, SETUP, active, check, establish, mac, receive, records, seed, signing
    from network import rule, view
    from transfer import CHUNK, Receiver, Sender, datagram, message_id
    from bcp import build
    from bcp.core import Core, HPKE
    from bcp.journal import Journal
    from bcp.wire import decode_ethernet, digest, ethernet, hpke_info
finally:
    sys.path[:] = _saved_path


def _setup(cores, frames):
    sessions = establish(cores, frames)
    origin = receive(cores[S], frames[8], A, 4).frame.fields
    route = receive(cores[B], frames[9], S, 4).frame.fields
    earlier = {decode_ethernet(frames[i], cores[S].profile)[2].fields[key]
               for i, key in ((0, "nonce"), (1, "responder_nonce"), (3, "nonce"),
                              (4, "responder_nonce"), (6, "nonce"))}
    check(origin["path"] == (A,) and route["path"] == (S, A)
          and route["edges"] == ((rule(S, A), 1),)
          and origin["node_signatures"] == route["node_signatures"][1:]
          and any(origin["nonce"]) and origin["nonce"] == route["nonce"] not in earlier
          and origin["sequence"] == route["sequence"] == 1
          and origin["issued"] == route["issued"] == SETUP
          and origin["expires"] == route["expires"] == SETUP+30, "reverse route extension")
    return sessions


def verify_page(data: bytes, case: str, html: bytes) -> tuple[list[bytes], dict]:
    """Check capture order on the host clock and signed lifetimes at synthetic T+1."""
    check(type(data) is bytes and type(case) is str and case in ("page", "cut"), "capture or case")
    check(type(html) is bytes and 1 <= len(html) <= 8192, "page size")
    chunks = (len(html)+CHUNK-1)//CHUNK
    cut = case == "cut"
    check(not cut or chunks > 1, "cut needs a second chunk")
    frames, stamps = records(data, 12+(5 if cut else 4*chunks))
    check(all(a < b for a, b in zip(stamps, stamps[1:])), "capture time")
    state = active()
    keys = {n: X25519PrivateKey.from_private_bytes(seed(b"encryption", n)) for n in (A, B)}
    relay_key = signing(b"device")[S-1]
    with ExitStack() as stack:
        cores = {n: Core(state.profile, n, mac(n), view(state, state), stack.enter_context(closing(Journal())),
                         decryption_key=keys.get(n)) for n in (A, S, B)}
        sessions = _setup(cores, frames)
        # Each direction used sequence one on both legs for its signed route.
        seq = {A: 1, B: 1}
        seen = set()
        wire = iter(frames[10:])

        def packet(src, dst, kind, *, forward=True):
            incoming = receive(cores[S], next(wire), src, kind)
            frame = incoming.frame
            f = frame.fields
            seq[src] += 1
            check(incoming.action == "FORWARD" and f["sequence"] == seq[src]
                  and f["session"] == sessions[src] and f["hop_index"] == 0
                  and f["path"] == (src, S, dst) and f["max_hops"] == 2
                  and (f["rule"], f["version"]) == (rule(src, dst), 1)
                  and f["edges"] == ((rule(src, S), 1), (rule(S, dst), 1))
                  and (f["issued"], f["expires"]) == (SETUP, SETUP+60), "path or lifetime")
            for token in (f["packet"], f["enc"]):
                check(any(token) and token not in seen, "packet or encapsulation reuse")
                seen.add(token)
            if forward:
                raw = next(wire)
                wrapped = build.rewrap(frame, sessions[dst], seq[src], 1, relay_key)
                check(raw == ethernet(mac(dst), mac(S), wrapped.encode()), "forwarding pair")
                received = receive(cores[dst], raw, S, kind)
                check(received.action == "DELIVER"
                      and received.disposition == ("NEW" if kind == 5 else "RECEIPT"), "delivery")
                clear = received.plaintext
            else:
                # The public fixture key authenticates the last input without
                # simulating a delivery or adding an entry to B's journal.
                try:
                    clear = HPKE.decrypt(f["enc"]+f["ciphertext"], keys[dst], info=hpke_info(frame))
                except InvalidTag as exc:
                    raise ValueError("cut DATA authentication") from exc
            if kind == 5:
                check(f["message"] == message_id(clear) and f["request_hash"] == digest(clear), "DATA")
                cores[src].journal.remember_request(src, dst, f["message"], f["request_hash"], clear)
            return f, clear

        _, request = packet(B, A, 5)
        identity = request[8:24]
        check(request == datagram(identity, b"one.lab/"), "page request")
        sender, receiver = Sender(identity, html), Receiver(identity, len(html), digest(html))
        delivered = receipts = 0
        for index in range(2 if cut else chunks):
            expected, = sender.poll(0, before=min(sender.base+CHUNK, len(html)))
            blocked = cut and index == 1
            fields, chunk = packet(A, B, 5, forward=not blocked)
            check(chunk == expected, "page chunk")
            if blocked:
                break
            ack = receiver.accept(chunk)
            delivered += 1
            receipt, clear = packet(B, A, 6)
            check(clear == build.receipt_plaintext(A, fields["message"], fields["request_hash"], 2, ack),
                  "completion receipt")
            sender.receipt(receipt["message"], ack)
            receipts += 1
        check(next(wire, None) is None, "extra traffic")
        if cut:
            check(not sender.complete and not receiver.complete and sender.base == CHUNK, "cut position")
        else:
            check(sender.complete and receiver.complete and receiver.result() == html, "page result")

    # Publication and the reason for a missing egress are predictions for
    # comparison with the journal. Neither follows from the capture alone.
    return frames, dict(case=case, sha256=digest(html).hex(), bytes=len(html), request=identity.hex(),
                        delivered=delivered, receipts=receipts, published=not cut,
                        refusal="WAIT_SYNC/REJECT" if cut else "")
