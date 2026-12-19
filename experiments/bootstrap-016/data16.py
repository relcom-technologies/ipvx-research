"""Fresh, memory-only BCP 0.2 traffic after the caller authenticates H3 or H4.

The public replay verifies signed packets and source policy. It cannot prove
decryption, non-emission outside the transcript, or an earlier node's erasure.
"""
from contextlib import ExitStack, closing
from pathlib import Path
from secrets import token_bytes
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"stack-001"))
from network import EPOCH, mac, rule, view
from peer import Peer
from bootstrap import require
from bcp.core import Core
from bcp.journal import Journal
from bcp.wire import Reject, decode_ethernet, digest, ethernet
from select_path import choose
from transfer import datagram, message_id


def _cores(stack, snapshot, relay, source, actors=None):
    require(type(relay) is int and relay in (3, 4)
            and type(source) is int and source in (1, 2), "path")
    height = snapshot.checkpoint.number
    require(height in (3, 4), "checkpoint height")
    state = view(snapshot, snapshot)
    state.check(snapshot.profile, snapshot.checkpoint, snapshot.checkpoint.timestamp)
    cores = {}
    for n in (source, 3-source, relay):
        node = state.node(n, epoch=height-2 if n == relay else 1, role=2 if n == relay else 1)
        if n != relay:
            policy = snapshot.connections.get(rule(n, 3-n))
            expected = 2 if n == source else 1
            require(policy is not None and (policy.source, policy.destination) == (n, 3-n)
                    and policy.version == policy.status == expected, "withdrawn direction")
        if actors is not None:
            require(n in actors and tuple(k.public_key().public_bytes_raw() for k in actors[n])
                    == (node.signing_key, node.encryption_key), "current device keys")
        journal = stack.enter_context(closing(Journal()))
        cores[n] = Core(snapshot.profile, n, mac(n), state, journal,
                        decryption_key=actors[n][1] if actors is not None and n != relay else None)
    return cores


def _refusal(code, call, *args, **kwargs):
    try:
        call(*args, **kwargs)
    except Reject as err:
        require(err.code == code, "unexpected refusal: "+err.code)
        return err.code
    raise ValueError("missing refusal: "+code)


def _wire(sender, msg):
    return ethernet(bytes.fromhex(msg["destination"]), mac(sender), bytes.fromhex(msg["body"]))


def exercise(snapshot, relay, source, actors):
    """Run both directions on two newly admitted sessions. No persisted peer state."""
    with ExitStack() as stack:
        cores = _cores(stack, snapshot, relay, source, actors)
        peers = {}
        for n, core in cores.items():
            peer = Peer(n, HERE)  # No Port is opened.
            peer.key, peer.decrypt = actors[n]
            peer.core, peer.compact = core, False
            peer.ms = (snapshot.checkpoint.timestamp-EPOCH)*1000
            if n != relay:
                peer.target = 3-n
            peers[n] = peer
        setup = []

        def send(sender, msg):
            setup.append(_wire(sender, msg).hex())
            return peers[msg["to"]].receive(sender, msg)["out"]

        other = 3-source
        for endpoint in (source, other):
            challenge = send(relay, peers[relay].hello(endpoint))
            confirm = send(endpoint, challenge)
            require(send(relay, confirm) is None, "handshake")
        for endpoint in (source, other):
            extension = send(endpoint, peers[endpoint].announce(relay))
            require(send(relay, extension) is None, "route")

        identity = token_bytes(16)
        clear = datagram(identity, b"BOOTSTRAP-016")
        denied = _refusal("NO_AUTHORIZED_ROUTE", peers[source].packet, clear)
        packet = peers[other].packet(clear)
        forward = peers[relay].receive(other, packet)
        require(forward["action"] == "FORWARD", "relay decision")
        raw = _wire(relay, forward["out"])
        decision = cores[source].receive(raw, **peers[source].clock())
        require(decision.action == "DELIVER" and decision.disposition == "NEW"
                and decision.plaintext == clear, "destination plaintext")
        return dict(setup=setup, ingress=_wire(other, packet).hex(), egress=raw.hex(),
                    stream_id=identity.hex(), denied=denied, delivered=decision.action)


def _frame(encoded):
    require(type(encoded) is str and 120 <= len(encoded) <= 3028, "frame size")
    raw = bytes.fromhex(encoded)
    require(raw.hex() == encoded, "frame encoding")
    return raw


def _setup(cores, relay, source, frames, clock):
    require(type(frames) is list and len(frames) == 10, "setup")
    raw = list(map(_frame, frames))
    now = clock["now"]
    nonces, sessions = set(), {}
    for i, peer in enumerate((source, 3-source)):
        hello, challenge, confirm = raw[3*i:3*i+3]
        h = cores[peer].receive(hello, **clock)
        require(h.action == "PENDING_CHALLENGE" and h.frame.fields["node"] == relay, "hello")
        cores[relay].sent_hello(h.frame, 0)
        c = cores[relay].receive(challenge, **clock)
        f = c.frame.fields
        require(c.action == "CONFIRM_SESSION" and (f["initiator"], f["responder"]) == (relay, peer)
                and f["expires"] == now+200, "challenge")
        for nonce in (h.frame.fields["nonce"], f["responder_nonce"]):
            require(any(nonce) and nonce not in nonces, "session nonce")
            nonces.add(nonce)
        cores[peer].sent_challenge(c.frame, 0)
        reply = cores[peer].receive(confirm, **clock)
        require(reply.action == "ADMIT_SESSION", "confirmation")
        cores[relay].sent_confirm(reply.frame, 0, now, clock_trusted=True)
        sessions[peer] = f["session"]

    for i, peer in enumerate((source, 3-source)):
        a = cores[relay].receive(raw[6+2*i], **clock)
        b = cores[3-peer].receive(raw[7+2*i], **clock)
        require(a.action == b.action == "CACHE_ROUTE", "route")
        u, v = a.frame.fields, b.frame.fields
        require(u["path"] == (peer,) and v["path"] == (relay, peer)
                and v["edges"] == ((rule(relay, peer), 1),)
                and u["node_signatures"] == v["node_signatures"][1:]
                and any(u["nonce"]) and u["nonce"] == v["nonce"] not in nonces
                and u["sequence"] == v["sequence"] == 1
                and u["issued"] == v["issued"] == now
                and u["expires"] == v["expires"] == now+30, "route extension")
        nonces.add(u["nonce"])
    return sessions


def audit(snapshot, relay, source, log):
    """Rebuild the public decisions, ending at the destination's private-key boundary."""
    require(type(log) is dict and log.keys() == {
        "setup", "ingress", "egress", "stream_id", "denied", "delivered"
    } and log["delivered"] == "DELIVER", "transcript")
    identity = log["stream_id"]
    require(type(identity) is str and len(identity) == 32
            and bytes.fromhex(identity).hex() == identity, "stream identity")
    clear = datagram(bytes.fromhex(identity), b"BOOTSTRAP-016")
    now = snapshot.checkpoint.timestamp
    clock = dict(now=now, monotonic=0, clock_trusted=True)
    with ExitStack() as stack:
        cores = _cores(stack, snapshot, relay, source)
        sessions = _setup(cores, relay, source, log["setup"], clock)
        other, size = 3-source, len(clear)+16

        def select(n):
            return choose(cores[n], destination=3-n, connection=(rule(n, 3-n), 1),
                          traffic=0, size=size, up={relay: {sessions[n]}}, **clock)

        # Both routes were admitted. Isolate the withdrawn connection from
        # a missing route or a stale edge as the reason for the refusal.
        state = cores[source].state
        nodes = (source, relay, other)
        edges = ((rule(source, relay), 1), (rule(relay, other), 1))
        state.authorize_path(nodes, edges, traffic=0, size=size)
        refusal = _refusal("POLICY_DENIED", state.authorize_path, nodes, edges,
                           connection=(rule(source, other), 1), traffic=0, size=size, max_hops=2)
        denied = _refusal("NO_AUTHORIZED_ROUTE", select, source)
        require(log["denied"] == denied, "source decision")
        chosen = select(other)
        forwarded = cores[relay].receive(_frame(log["ingress"]), **clock)
        f = forwarded.frame.fields
        require(forwarded.action == "FORWARD" and forwarded.frame.kind == 5
                and f["path"] == chosen.nodes == (other, relay, source)
                and f["edges"] == chosen.edges == ((rule(other, relay), 1), (rule(relay, source), 1))
                and (f["rule"], f["version"]) == (rule(other, source), 1)
                and f["session"] == chosen.session and f["sequence"] == 2
                and f["hop_index"] == 0 and f["max_hops"] == 2
                and (f["issued"], f["expires"]) == (now, now+60)
                and f["message"] == message_id(clear) and f["request_hash"] == digest(clear)
                and len(f["ciphertext"]) == size and any(f["packet"]) and any(f["enc"]), "DATA")
        raw = _frame(log["egress"])
        frame = decode_ethernet(raw, snapshot.profile)[2]
        g = frame.fields
        require(frame.kind == 5 and g["immutable"] == f["immutable"] and g["hop_index"] == 1
                and g["session"] == sessions[source] and g["sequence"] == 2, "relay output")
        _refusal("STATE_UNAVAILABLE", cores[source].receive, raw, **clock)
        return dict(handshakes=2, route_frames=4, data_frames=2, relay_epoch=state.node(relay).epoch,
                    denied=denied, policy=refusal, sessions=[s.hex() for s in sessions.values()],
                    packet=f["packet"].hex(), plaintext_verified=False)
