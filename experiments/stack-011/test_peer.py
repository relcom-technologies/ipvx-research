"""Exercise the actual Python activation and rejection paths without sockets."""
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from change_peer import ChangePeer
from generate import EPOCH, OLD, NEW, checkpoint, flip, seed, signing, transition
from peer import Peer
from bootstrap import Port
from link_record import accept, wrap
from network import S
from store import observe


class Activation(unittest.TestCase):
    def setUp(self):
        self.home = self.enterContext(tempfile.TemporaryDirectory())
        self.signals = self.enterContext(patch("change_peer.signal"))
        self.clock = 0
        self.row = r = transition(slot=S, delay=9, masks=(7,7,15,14))
        self.actor = a = ChangePeer.__new__(ChangePeer)
        Peer.__init__(a, S, self.home)
        self.addCleanup(a.close)
        a.key = signing(b"device")[S-1]
        a.decrypt = X25519PrivateKey.from_private_bytes(seed(b"encryption", S))
        a.enrolled = False
        a.queue, a.events, a.ports, a.excluded = {}, {}, {}, set()
        a.control = object()
        a.elapsed = lambda: self.clock
        a.run("pin", 0)
        a.run("provision", 0, local=r["local"].hex())
        a.enrolled = True
        a.port = Port(a.path, a.initial_pins({}), provision=True)
        a.name = None
        a.install(accept(a.port, S, r["old"], now=EPOCH, trusted=True, namespace=a.namespace))
        a.events["heads"] = [r["initial"].hex()]
        a.direction, a.held, a.seen, a.rebinding = (1,2), None, set(), False
        a.recovery_chunks, a.total = 40, 8193
        self.obsolete, _ = checkpoint(S, OLD, 7, 2, EPOCH+9, r["initial"])
        self.proof = wrap(S, r["certificate"])

    def submit(self, raw):
        with patch("change_peer.receive", return_value=raw):
            return self.actor.refresh()

    def arm(self):
        self.actor.arm(self.row["policy"].hex(), 8193)

    def test_deadline(self):
        self.arm()
        a = self.actor
        self.clock = 8999999
        a.ms = self.clock//1000
        self.assertEqual(a.current().height, 1)
        self.assertFalse(self.submit(self.proof))
        self.assertIsNone(a.proof)
        a.queue[6] = 1, b"stale"
        # Deliberately leave the last poll time just before T.
        self.clock += 1
        with self.assertRaisesRegex(ValueError, "pending"):
            a.send(dict(ticket=6))
        self.assertEqual(a.queue, {})
        self.assertEqual(a.stamps, {"closed": 9000000})
        with patch.object(a, "incoming", return_value=b"untrusted") as take:
            self.assertFalse(a.handle(1))
            take.assert_called_once_with(1)
        a.poll()
        self.signals.assert_called_once_with("closed", at_us=9000000)

    def test_invalid_policy(self):
        for k in (0, 4, 43, 61, 83):
            with self.assertRaises(ValueError):
                self.actor.arm(flip(self.row["policy"], k).hex(), 8193)
            self.assertIsNone(self.actor.policy)
        self.arm()
        with self.assertRaises(ValueError):
            self.arm()

    def conflict(self, after):
        self.arm()
        a = self.actor
        self.clock = 9400000
        a.ms = 9400
        other = transition(slot=S, delay=9, masks=(7,7,15,14), second=dict(serial=2))
        self.assertEqual(self.row["policy"], other["policy"])
        self.assertNotEqual(self.row["final"], other["final"])
        second = wrap(S, other["certificate"])
        with patch("live.signal"):
            self.assertFalse(self.submit(self.proof))
            if after:
                self.assertFalse(self.submit(self.row["next"]))
            for record in (self.proof, flip(second, 14+572), flip(second, -1)):
                self.assertFalse(self.submit(record))
            self.assertEqual(a.proof.final, self.row["final"])
            self.assertEqual(a.closed(), not after)
            a.queue[6] = 1, b"stale"
            self.assertFalse(self.submit(second))
            for record in (self.proof, self.row["next"], other["next"]):
                self.assertFalse(self.submit(record))
            self.assertEqual(a.changed, after)
        self.assertTrue(a.closed())
        self.assertFalse(a.queue)
        self.assertFalse(a.links)
        with self.assertRaisesRegex(ValueError, "pending"):
            a.current()
        with self.assertRaisesRegex(ValueError, "signed conflict"):
            observe(*a.store, now=EPOCH+10, trusted=True)

    def test_conflict_pending(self):
        self.conflict(False)

    def test_conflict_active(self):
        self.conflict(True)

    def test_rotated(self):
        self.arm()
        a = self.actor
        self.clock = 9400000
        a.ms = 9400
        a.poll()
        self.assertFalse(self.submit(self.obsolete))
        self.assertFalse(self.submit(flip(self.proof, -1)))
        self.assertFalse(self.submit(self.row["next"]))
        self.assertIsNone(a.proof)
        self.assertFalse(self.submit(self.proof))
        self.assertFalse(self.submit(self.proof))
        self.assertFalse(self.submit(flip(self.proof, 14+572)))
        self.assertFalse(self.submit(flip(self.proof, -1)))
        self.assertFalse(self.submit(self.obsolete))
        self.assertFalse(self.submit(flip(self.row["next"], -1)))
        self.assertFalse(a.changed)
        with self.assertRaisesRegex(ValueError, "pending"):
            a.current()
        with patch("live.signal") as report:
            self.assertFalse(self.submit(self.row["next"]))
            report.assert_called_once_with("advanced", digest=self.row["final"].hex())
        self.assertEqual(a.current().height, 2)
        self.assertFalse(self.submit(self.proof))
        self.assertFalse(self.submit(self.row["next"]))
        self.assertEqual(a.current().height, 2)
        self.assertEqual(a.events["heads"][-1], self.row["final"].hex())
        wrong, _ = checkpoint(S, OLD, 7, 3, EPOCH+9, self.row["final"], withdrawn=[1,2])
        right, _ = checkpoint(S, NEW, 7, 3, EPOCH+9, self.row["final"], withdrawn=[1,2])
        self.assertFalse(self.submit(wrong))
        self.assertEqual(a.current().height, 2)
        self.assertEqual(list(a.stamps), ["closed", "unproved", "buffered", "retired", "activated", "obsolete"])
        with patch.object(a, "finish", return_value=True) as finish:
            self.assertTrue(self.submit(right))
            finish.assert_called_once()
        self.assertEqual(a.port.current(now=EPOCH+9, trusted=True).height, 3)
