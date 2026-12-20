from contextlib import closing
from pathlib import Path
import tempfile
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from link_record import (A, B, PROFILE, Invitation, UPDATE, accept, digest, encode, keys,
                         registration, respond, unwrap, wrap)
from network import EPOCH, PEERS, START, NameFailure, issue, registry
from bootstrap import Pins, Port


class BootFrames(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.signers = [Ed25519PrivateKey.generate() for _ in PEERS]
        self.pairs = [[k.public_key().public_bytes_raw().hex(),
                       X25519PrivateKey.generate().public_key().public_bytes_raw().hex()] for k in self.signers]
        self.witness = [Ed25519PrivateKey.generate() for _ in PEERS]
        self.pins = Pins(PROFILE, 0, START, tuple(k.public_key().public_bytes_raw() for k in self.witness))
        self.start, self.first_id = issue(self.witness, registry(self.pairs), 1, EPOCH, START)
        self.withdraw, self.last_id = issue(self.witness, registry(self.pairs, [A,B]), 2, EPOCH+1, self.first_id)
        self.port = self.enterContext(closing(Port(self.home/"state", self.pins, provision=True)))

    def submit(self, raw, *, trusted=True, now=EPOCH+1):
        return accept(self.port, A, raw, now=now, trusted=trusted)

    def test_scoped_invitation_is_consumed_even_on_failure(self):
        pin = digest(keys(self.pairs[0]))
        one = Invitation(A, pin)
        request = one.request
        answer = respond(A, request, self.pairs[0], self.signers[0])
        self.assertEqual(one.consume(answer), self.pairs[0])
        with self.assertRaisesRegex(ValueError, "spent"):
            one.consume(answer)
        for reply in (answer, answer[:-1], answer+b"x"):
            next_one = Invitation(A, pin)
            with self.assertRaises(ValueError):
                next_one.consume(reply)
            with self.assertRaisesRegex(ValueError, "spent"):
                next_one.consume(answer)
        with self.assertRaisesRegex(ValueError, "unapproved"):
            registration(A, request, digest(keys(self.pairs[1])), answer)
        with self.assertRaises(InvalidSignature):
            registration(A, request, pin, respond(A, request, self.pairs[0], self.signers[1]))
        with self.assertRaises(ValueError):
            respond(B, request, self.pairs[1], self.signers[1])
        with self.assertRaises(ValueError):
            respond(A, wrap(A, unwrap(A, request)[:-32]+bytes(32)), self.pairs[0], self.signers[0])

    def test_boot_advance_and_rollback(self):
        with self.assertRaisesRegex(ValueError, "gap"):
            self.submit(encode(A, self.withdraw))
        for bundle in (self.start, self.start, self.withdraw):
            self.assertEqual(self.submit(encode(A, bundle)), bundle)
        with self.assertRaisesRegex(ValueError, "rollback"):
            self.submit(encode(A, self.start))
        self.assertEqual(self.port.current(now=EPOCH+1, trusted=True).identity, self.last_id)

    def test_reject_all_truncations_and_wrong_port(self):
        frame = encode(A, self.start)
        for length in range(len(frame)):
            with self.assertRaises(ValueError):
                self.submit(frame[:length])
        for bad in (encode(B, self.start), frame+b"x", frame[:12]+b"xx"+frame[14:],
                    frame[:14]+b"IXQ2"+frame[18:], frame+bytes(1515)):
            with self.assertRaises(ValueError):
                self.submit(bad)
        self.assertEqual(self.submit(frame), self.start)

    def test_forged_statement_or_bad_clock_never_installs_a_tip(self):
        frame = encode(A, self.start)
        offset = 14+UPDATE.size+len(bytes.fromhex(self.start["record"]))-1
        with self.assertRaisesRegex(ValueError, "signature"):
            self.submit(frame[:offset]+bytes([frame[offset]^1])+frame[offset+1:])
        for params in ({"trusted":False},{"now":EPOCH-6},{"now":EPOCH+1801}):
            with self.assertRaises(ValueError):
                self.submit(frame, **params)
        with self.assertRaisesRegex(ValueError, "no state"):
            self.port.current(now=EPOCH, trusted=True)

    def test_newer_signed_head_disables_old_view_even_with_incomplete_state(self):
        self.submit(encode(A, self.start))
        frame = encode(A, self.withdraw)
        for bad in (frame[:-1], frame[:19]+b"\x00"+frame[20:],
                    frame[:-1]+bytes([frame[-1]^1])):
            with self.assertRaises((ValueError, NameFailure)):
                self.submit(bad)
            self.assertEqual(self.port.current(now=EPOCH+1, trusted=True).identity, self.last_id)
            with self.assertRaisesRegex(ValueError, "rollback"):
                self.submit(encode(A, self.start))
        self.assertEqual(self.submit(frame), self.withdraw)

    def test_conflicting_quorum_remains_locked(self):
        self.submit(encode(A, self.start))
        other, _ = issue(self.witness, registry(self.pairs, [B,A]), 1, EPOCH, START)
        with self.assertRaisesRegex(ValueError, "conflict"):
            self.submit(encode(A, other))
        with self.assertRaisesRegex(ValueError, "conflict"):
            Port(self.home/"state", self.pins)
