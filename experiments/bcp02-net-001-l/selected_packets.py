"""Local packet checks using the NFT numbers issued by the EVM fixture."""
from types import SimpleNamespace
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey

from bcp import build
from bcp.wire import Reject, ethernet, uint
from integration.bcp02.journal import BoundJournal
from integration.bcp02.runtime import AdapterCore
from integration.bcp02.tests.cycle_fixture import encryption, h, mac, signing
from publication_budget import SECOND


def exercise(case, *, complete=False, delays_ms=(20_000, 750, 1250), before_ready=None):
    lab = case.start()
    if complete:
        # Keep the oldest point within the 1800 s budget across 1200 s gaps.
        lab.epoch = case.chain.points[1].timestamp + 400
    setup = case.accepted(1)
    delivery = getattr(case, "delivery", None)
    a, r, b = lab.scope.nfts
    ar, ra, rb, br = lab.scope.edges
    ab, ba = lab.scope.connections
    profile, cp = setup.profile, setup.checkpoint
    case.enterContext(patch("integration.bcp02.runtime.time", SimpleNamespace(monotonic=lab.monotonic)))
    # Test key slots and local MAC addresses are independent of registry IDs.
    cores, keys, links = {}, {}, {}
    for slot, (role, nft) in enumerate(zip(("A", "R", "B"), lab.scope.nfts, strict=True), 1):
        keys[nft], links[nft] = signing(slot), mac(slot)
        journal = BoundJournal(":memory:", profile, nft)
        case.addCleanup(journal.close)
        cores[nft] = AdapterCore(lab.ports[role], journal, lab.scope, nft, links[nft],
                                 decryption_key=encryption(slot))

    def clock():
        return dict(now=lab.wall(), monotonic=lab.monotonic(), clock_trusted=True)

    decisions = []

    def receive(src, dst, frame):
        target = b"\xff"*6 if frame.kind == 1 else links[dst]
        result = cores[dst].receive(ethernet(target, links[src], frame.encode()), **clock())
        decisions.append(result.action)
        return result

    def handshake(src, dst, label):
        first, second = setup.nodes[src], setup.nodes[dst]
        nonce = h(f"{label}:{src}:{dst}")
        hello = build.hello(profile, src, first.epoch, nonce, cp, first.roles, links[src], keys[src])
        cores[src].sent_hello(hello, **clock())
        receive(src, dst, hello)
        transcript = (uint(src, 32) + uint(dst, 32) + uint(first.epoch, 8) + uint(second.epoch, 8)
                      + nonce + h(f"reply:{label}:{src}:{dst}") + links[src] + links[dst] + cp.encode()
                      + bytes((first.roles, second.roles, 0, 0)) + uint(lab.wall()+200, 8))
        challenge = build.handshake(profile, 2, transcript, keys[dst])
        cores[dst].sent_challenge(challenge, **clock())
        receive(dst, src, challenge)
        confirm = build.handshake(profile, 3, transcript, keys[src])
        cores[src].sent_confirm(confirm, **clock())
        receive(src, dst, confirm)
        return confirm.fields["session"]

    def forward(frame, session):
        src, relay, dst = frame.fields["path"]
        case.assertEqual(relay, r)
        decision = receive(src, r, frame)
        case.assertEqual((decision.action, decision.plaintext), ("FORWARD", None))
        onward = build.rewrap(decision.frame, session, 1, 1, keys[r])
        case.assertEqual(onward.fields["immutable"], frame.fields["immutable"])
        return receive(r, dst, onward)

    def outbound(label, left, sequence):
        payload, message = label.encode(), h("message " + label)
        return cores[a].prepare_data(plaintext=payload, path=(a, r, b), edges=((ar, 1), (rb, 1)),
            connection=ab, session=left, sequence=sequence, message=message, packet_id=h("data " + label),
            key=keys[a], expires=lab.wall()+60, **clock())

    def request(label):
        left, right = handshake(a, r, label), handshake(r, b, label)
        payload, message = label.encode(), h("message " + label)
        data = outbound(label, left, 1)
        delivered = forward(data, right)
        case.assertEqual((delivered.disposition, delivered.plaintext), ("NEW", payload))
        digest = delivered.frame.fields["request_hash"]
        plain = build.receipt_plaintext(a, message, digest, 1)
        receipt = build.packet(profile, 6, cp, setup.nodes[b], setup.nodes[a], setup.connections[ba],
            message, h("receipt " + label), plain, (b, r, a), ((br, 1), (ra, 1)),
            right, 1, 0, keys[b], keys[b], X25519PublicKey.from_public_bytes(setup.nodes[a].encryption_key),
            issued=lab.wall(), expires=lab.wall()+60, request_hash=digest)
        return receipt, left

    def advance(until, point):
        # Keep the five-second polling grid across fractional packet delays.
        period = 5 * SECOND
        case.assertGreaterEqual(until, lab.tick)
        lab.chain.syncing = {"busy": True}
        for tick in range((lab.tick // period + 1) * period, until+1, period):
            lab.tick = tick
            case.assertEqual(lab.sender.poll(clock_trusted=True), point)
            case.assertEqual([lab.read(p) for p in lab.ports.values()], ["ACCEPT"]*3)
        lab.chain.syncing = False
        lab.tick = until

    def wait(index):
        # Prepare the pending frame one second before the next ready response.
        at = (case.chain.points[index].timestamp-case.chain.points[1].timestamp)*SECOND
        if before_ready is not None:
            before_ready(index, lambda until: advance(until, cp))
        advance(at-SECOND, cp)

    def refusal(index, src, packet, reason):
        before = len(decisions)
        case.assertEqual(cores[r].journal.saved_checkpoint(), cp)
        changed = case.accepted(index)
        raw = ethernet(links[r], links[src], packet.encode())
        if delivery is not None:
            delay = delays_ms[index-2] * (SECOND // 1000)
            advance(lab.tick + delay, changed.checkpoint)
            code = delivery.refuse(cores[r], raw, clock=clock, emitted=lambda: len(decisions)-before)
        else:
            with case.assertRaises(Reject) as rejected:
                receive(src, r, packet)
            code = rejected.exception.code
        case.assertEqual(code, reason)
        case.assertLess(lab.wall(), packet.fields["expires"])
        case.assertEqual(cores[r].journal.saved_checkpoint(), changed.checkpoint)
        return changed

    if delivery is not None:
        advance(delivery.timeline.start * (SECOND // 1000), cp)
    first, left = request("control")
    case.assertEqual(forward(first, left).disposition, "RECEIPT")
    wait(2)
    held, _ = request("before withdrawal")
    changed = refusal(2, b, held, "POLICY_DENIED")
    if not complete:
        return

    # Reverse permission has gone. A forward transfer still works until
    # the separate R-B withdrawal. Use the same session for both frames.
    cp = changed.checkpoint
    wait(3)
    left, right = handshake(a, r, "edge"), handshake(r, b, "edge")
    control = forward(outbound("forward control", left, 1), right)
    case.assertEqual((control.disposition, control.plaintext), ("NEW", b"forward control"))
    pending = outbound("before edge change", left, 2)
    case.assertEqual(pending.fields["checkpoint"], cp)
    changed = refusal(3, a, pending, "POLICY_DENIED")

    # R->B has been withdrawn while B->R is still active. BCP 0.2 announces
    # HELLO before any neighbor decision. The responder must not answer it.
    for src, dst in ((r, b), (b, r)):
        lab.tick += SECOND
        with case.assertRaisesRegex(Reject, "POLICY_DENIED"):
            handshake(src, dst, "one-sided")
        case.assertEqual(decisions[-1], "PENDING_CHALLENGE")
        case.assertFalse(cores[dst]._core._confirms)  # no CHALLENGE was sent

    # R-B is already closed. Test only the first hop with an intentionally
    # unauthorized DATA in the local harness. Do not send it to B.
    cp = changed.checkpoint
    wait(4)
    left = handshake(a, r, "before rotation")
    node = changed.nodes[a]
    probe = build.packet(profile, 5, cp, node, changed.nodes[b], changed.connections[ab],
        h("N06 message"), h("N06 packet"), b"negative only", (a, r, b),
        tuple((e, changed.edges[e].version) for e in (ar, rb)), left, 1, 0,
        keys[a], keys[a], X25519PublicKey.from_public_bytes(changed.nodes[b].encryption_key),
        issued=lab.wall(), expires=lab.wall()+60)
    # Authentication consumes sequence 1 even when policy denies forwarding.
    held = build.rewrap(probe, left, 2, 0, keys[a])
    case.assertEqual(held.fields["immutable"], probe.fields["immutable"])
    with case.assertRaises(Reject) as control:
        receive(a, r, probe)
    case.assertEqual(control.exception.code, "POLICY_DENIED")
    pending = build.hello(profile, a, node.epoch, h("old hello"), cp, node.roles, links[a], keys[a])
    cores[a].sent_hello(pending, **clock())
    rotated = refusal(4, a, held, "KEY_REVOKED")
    case.assertEqual((node.epoch, rotated.nodes[a].epoch), (1, 2))
    case.assertEqual((changed.nodes[r], changed.nodes[b]), (rotated.nodes[r], rotated.nodes[b]))
    # HELLO is an additional check and cannot satisfy the DATA requirement.
    with case.assertRaisesRegex(Reject, "KEY_REVOKED"):
        receive(a, r, pending)
    case.assertEqual(cores[r].journal.saved_checkpoint(), rotated.checkpoint)

    # A valid HELLO with the replacement key only starts a challenge.
    # It cannot restore either the old neighbor permissions or the route.
    lab.tick += SECOND
    node = rotated.nodes[a]
    fresh = build.hello(profile, a, node.epoch, h("new hello"), rotated.checkpoint,
                        node.roles, links[a], signing(101))
    cores[a].sent_hello(fresh, **clock())
    case.assertEqual(receive(a, r, fresh).action, "PENDING_CHALLENGE")
