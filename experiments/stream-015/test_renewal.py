"""Signed renewal on the in-memory STREAM-014 opening, with virtual local clocks."""
from contextlib import ExitStack
from dataclasses import replace
from hashlib import sha256
import unittest
from unittest.mock import patch

from renewal import Participant, Pin, sites
from bcp.wire import decode_ethernet, ethernet
from runners.bcp02.routes import advertise
from topology import NOW, PROFILE, connection, edge, mac


AT = 2_500_000
ROUTE_END = 6_000_000 - 2_040_320  # The first wave expires before the old grant.


class Round:
    def __init__(self, source, stack):
        self.lab = lab = sites.Sites(source, "final", stack)
        paths, _ = lab.admit(bytes(sites.TOTAL))
        self.nodes = nodes = lab.paths[1]
        self.walk = nodes + nodes[-2::-1]
        sessions = tuple(lab.session[a, b] for a, b in zip(nodes, nodes[1:]))
        self.pin = Pin(nodes, sessions, tuple(p["context"] for p in paths),
                       lab.snap.checkpoint, lab.view.latest.checkpoint)
        self.grants = []
        self.clocks = dict.fromkeys(nodes, AT)
        self.workers = {n: self.worker(n, self.pin) for n in nodes}
        self.frames = []

    def worker(self, n, pin):
        seq = {p: self.lab.sequence[n, p] for p in self.nodes if (n, p) in self.lab.session}
        return Participant(self.lab.cores[n], self.lab.signers[n], pin, seq,
                           lambda: self.clocks[n], lambda t: self.grants.append((n, t)))

    def send(self, count):
        """Stop after the given submission, before the next ingress."""
        for n in self.walk[:count]:
            raw, _, _ = self.workers[n].step(self.frames[-1] if self.frames else None)
            self.frames.append(raw)
        return self.frames[-1]

    def origin(self, a, b, nonce):
        """A syntactically valid, freshly signed one-node advertisement."""
        route = advertise(PROFILE, self.pin.point, self.lab.snap.nodes[a], self.lab.signers[a],
                          self.lab.session[a, b], self.lab.sequence[a, b]+1, nonce, NOW+4, NOW+6)
        return ethernet(mac(b), mac(a), route.encode())


class Renewal(unittest.TestCase):
    def opening(self, source=1):
        stack = ExitStack()
        self.addCleanup(stack.close)
        return Round(source, stack)

    def test_signed_round_in_both_directions(self):
        for source in (1, 2):
            with self.subTest(source=source):
                r = self.opening(source)
                self.assertEqual(len(r.pin.encode()), 1499)
                self.assertEqual(r.lab.us(), 2_040_320)
                last = r.send(14)
                self.assertEqual(r.grants, [(n, AT) for n in r.nodes[:0:-1]])
                self.assertEqual(r.workers[source].step(last), (None, AT, AT))
                self.assertEqual(r.grants, [(n, AT) for n in r.nodes[::-1]])
                scope = sha256(r.pin.encode()).digest()
                previous = bytes(32)
                for phase, path in enumerate((r.nodes, r.nodes[::-1])):
                    wave = r.frames[7*phase:7*(phase+1)]
                    nonce = decode_ethernet(wave[0], PROFILE)[2].fields["nonce"]
                    bound = b"IPvX/STREAM-015/route\0"+scope+bytes([phase])+previous+nonce[:16]
                    self.assertEqual(nonce[16:], sha256(bound).digest()[:16])
                    self.assertNotEqual(nonce, previous)
                    for i, raw in enumerate(wave):
                        a, b = path[i:i+2]
                        dst, src, frame = decode_ethernet(raw, PROFILE)
                        self.assertEqual((dst, src, frame.kind), (mac(b), mac(a), 4))
                        f = frame.fields
                        self.assertEqual(f["path"], path[i::-1])
                        self.assertEqual(f["session"], r.lab.session[a, b])
                        self.assertEqual(f["sequence"], r.lab.sequence[a, b]+1)
                        self.assertEqual((f["nonce"], f["issued"], f["expires"]),
                                         (nonce, NOW+4, NOW+6))
                    previous = nonce
                with self.assertRaisesRegex(ValueError, "already committed"):
                    r.workers[source].step(last)
                self.assertEqual(len(r.grants), 8)

    def test_drop_fourth_outward_or_return_leaves_only_local_grants(self):
        for count, granted in ((4, 0), (11, 4)):
            with self.subTest(count=count):
                r = self.opening(2)
                lost = r.send(count)
                self.assertEqual(len(r.frames), count)
                self.assertEqual(r.grants, [(n, AT) for n in r.nodes[::-1][:granted]])
                self.assertIsNone(r.workers[2].granted)
                # Even eventual delivery at the old deadline cannot finish the wave.
                next_node = r.walk[count]
                r.clocks[next_node] = 4_000_000
                with self.assertRaises(ValueError):
                    r.workers[next_node].step(lost)
                self.assertEqual(len(r.grants), granted)

    def test_pin_shape_and_local_sessions(self):
        r = self.opening()
        pin = r.pin
        for bad in (replace(pin, nodes=pin.nodes[:-1]),
                    replace(pin, nodes=pin.nodes[:-1]+pin.nodes[:1]),
                    replace(pin, sessions=pin.sessions[:1]*7),
                    replace(pin, contexts=(pin.sessions[0], pin.contexts[1])),
                    replace(pin, contexts=(pin.contexts[0], bytes(32)))):
            with self.assertRaises(ValueError):
                bad.encode()
        with self.assertRaises(ValueError):
            pin.session(r.nodes[0], r.nodes[2])
        core = r.lab.cores[r.nodes[1]]
        for sid in pin.sessions[:2]:
            session = core._sessions[sid]
            for change in (dict(identity=b"x"*32), dict(initiator_epoch=2),
                           dict(responder_mac=bytes(6)), dict(expires=NOW+4),
                           dict(monotonic_deadline=4.540320)):
                with self.subTest(change=change), patch.dict(core._sessions,
                        {sid: replace(session, **change)}), self.assertRaises(ValueError):
                    pin.authorize(core, AT)

    def test_checkpoint_and_both_direction_permissions(self):
        r = self.opening()
        core = r.lab.cores[1]
        snap = core.state.packet
        changed = replace(snap, checkpoint=replace(snap.checkpoint, number=2))
        for field in ("packet", "latest"):
            with patch.object(core, "state", replace(core.state, **{field: changed})), \
                    self.assertRaisesRegex(ValueError, "checkpoint changed"):
                r.pin.authorize(core, AT)
        for path, limit in ((r.nodes, 1307), (r.nodes[::-1], 185)):
            key = edge(*path[3:5])
            rule = connection(path[0], path[-1])
            for table, ident, fields in (("edges", key, dict(status=2, version=2)),
                                         ("edges", key, dict(max_ciphertext=limit)),
                                         ("connections", rule, dict(max_hops=6)),
                                         ("connections", rule, dict(status=2))):
                # Keep the fixture checkpoint constant to isolate policy evaluation.
                rows = dict(getattr(snap, table))
                rows[ident] = replace(rows[ident], **fields)
                altered = replace(snap, **{table: rows})
                changed = replace(core.state, packet=altered, latest=altered)
                with self.subTest(path=path, fields=fields), patch.object(core, "state", changed), \
                        self.assertRaisesRegex(ValueError, "POLICY_DENIED"):
                    r.pin.authorize(core, AT)

    def test_wrong_opening_or_remote_session_breaks_round_binding(self):
        for field in ("primary", "alternate", "remote"):
            with self.subTest(field=field):
                r = self.opening()
                raw = r.send(1)
                if field == "remote":
                    pin = replace(r.pin, sessions=r.pin.sessions[:-1]+(b"s"*32,))
                else:
                    contexts = list(r.pin.contexts)
                    contexts[int(field == "alternate")] = b"x"*32
                    pin = replace(r.pin, contexts=tuple(contexts))
                worker = r.worker(r.nodes[1], pin)
                with self.assertRaisesRegex(ValueError, "round binding"):
                    worker.step(raw)
                self.assertTrue(worker.failed)
                self.assertFalse(r.grants)

    def test_invalid_signature_stops_participant(self):
        r = self.opening()
        raw = r.send(7)
        destination = r.workers[r.nodes[-1]]
        with self.assertRaisesRegex(ValueError, "AUTH_FAILED"):
            destination.step(raw[:-1]+bytes([raw[-1] ^ 1]))
        with self.assertRaisesRegex(ValueError, "stopped"):
            destination.step(raw)
        self.assertFalse(r.grants)

    def test_wrong_signed_suffix_and_unbound_return(self):
        r = self.opening()
        r.send(1)
        a, b = r.nodes[1:3]
        shorter = r.origin(a, b, r.workers[1].probe)
        with self.assertRaisesRegex(ValueError, "substituted route"):
            r.workers[b].step(shorter)

        r = self.opening()
        r.send(7)
        a, b = r.nodes[-1], r.nodes[-2]
        # Valid signature, right immediate peer, but no matching request nonce.
        unbound = r.origin(a, b, r.workers[a].nonce(b"a"*16))
        with self.assertRaisesRegex(ValueError, "round binding"):
            r.workers[b].step(unbound)
        self.assertFalse(r.grants)

    def test_invalid_origin_replay_and_unsolicited_answer(self):
        r = self.opening()
        raw = r.send(2)
        with self.assertRaisesRegex(ValueError, "unexpected origin"):
            r.workers[r.nodes[3]].step()
        with self.assertRaisesRegex(ValueError, "unexpected origin"):
            r.workers[1].step()
        with self.assertRaisesRegex(ValueError, "SESSION_REPLAY"):
            r.workers[r.nodes[1]].step(r.frames[0])
        unopened = self.opening(2)
        with self.assertRaisesRegex(ValueError, "unexpected input"):
            unopened.workers[2].step(raw)
        self.assertFalse(r.grants)
        self.assertFalse(unopened.grants)

    def test_expiry_or_clock_regression_during_verification(self):
        for invalid in (AT-1, 4_000_000):
            with self.subTest(clock=invalid):
                r = self.opening()
                raw = r.send(7)
                dst = r.nodes[-1]
                core = r.lab.cores[dst]
                receive = core.receive

                def verify(*args, **kwargs):
                    result = receive(*args, **kwargs)
                    r.clocks[dst] = invalid
                    return result

                with patch.object(core, "receive", verify), self.assertRaisesRegex(
                        ValueError, "local clock or grant"):
                    r.workers[dst].step(raw)
                self.assertFalse(r.grants)
                self.assertIsNone(r.workers[dst].granted)

    def test_expiry_between_route_admission_and_grant_or_export(self):
        for count in (3, 7, 11, 14):
            with self.subTest(submissions=count):
                r = self.opening()
                raw = r.send(count)
                previous = list(r.grants)
                n = r.walk[count]
                worker = r.workers[n]
                admit = worker.admit

                def delayed_admission(*args):
                    frame = admit(*args)
                    r.clocks[n] = ROUTE_END
                    return frame

                with patch.object(worker, "admit", delayed_admission), self.assertRaisesRegex(
                        ValueError, "announcement lifetime"):
                    worker.step(raw)
                self.assertEqual(r.grants, previous)
                self.assertIsNone(worker.granted)
                self.assertTrue(worker.failed)

    def test_fresher_answer_cannot_extend_outward_announcement(self):
        for at in (ROUTE_END-1, ROUTE_END):
            with self.subTest(at=at):
                r = self.opening(2)
                for n in r.nodes[1:]:
                    r.clocks[n] = 3_000_000
                raw = r.send(14)
                self.assertEqual(decode_ethernet(raw, PROFILE)[2].fields["expires"], NOW+7)
                r.clocks[2] = at
                if at < ROUTE_END:
                    self.assertEqual(r.workers[2].step(raw), (None, at, at))
                    self.assertEqual(r.grants[-1], (2, at))
                else:
                    with self.assertRaisesRegex(ValueError, "announcement lifetime"):
                        r.workers[2].step(raw)
                    self.assertEqual(r.grants, [(n, 3_000_000) for n in r.nodes[:0:-1]])
