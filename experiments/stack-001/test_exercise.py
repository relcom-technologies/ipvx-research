from copy import deepcopy
from pathlib import Path
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from exercise import Lab, run
from network import A, B, R, S, EPOCH, START, PEERS, NameFailure, issue, registry, digest
from peer import Peer
from bcp.wire import Reject


class IntegratedTransfer(unittest.TestCase):
    def test_two_directions_and_encodings(self):
        for source in (A, B):
            for compact in (False, True):
                with self.subTest(source=source, compact=compact):
                    r = run(source, 8193, compact)
                    expected = digest((bytes(range(251))*33)[:8193]).hex()
                    self.assertEqual((r["source_sha256"], r["destination_sha256"]), (expected, expected))
                    self.assertNotEqual(r["initial_checkpoint"], r["final_checkpoint"])
                    self.assertTrue(r["primary_stopped"])
                    self.assertEqual((r["new_deliveries"], r["duplicates"], r["completed_receipts"]), (65, 1, 65))
                    self.assertEqual(r["full_frames"]+r["compact_records"], 65*4+23)
                    self.assertEqual(bool(r["compact_records"]), compact)
                    self.assertEqual(r["relay_after_withdrawal"], "POLICY_DENIED")
                    self.assertEqual(r["source_after_withdrawal"], "NO_AUTHORIZED_ROUTE")
                    self.assertEqual(r["alternate_retry"]["message"], r["dropped_receipt"]["message"])
                    self.assertNotEqual(r["alternate_retry"]["packet"], r["dropped_receipt"]["packet"])

    def test_children_exit_even_on_abort(self):
        with self.assertRaisesRegex(ValueError, "exercise parameters"):
            with Lab() as lab:
                children = tuple(lab.processes.values())
                self.assertEqual(len({p.pid for p in children}), 4)
                lab.exercise(A, 1_000_001, False)
        self.assertTrue(all(p.poll() == 0 for p in children))


class ColdStart(unittest.TestCase):
    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.peers = {}
        for n in PEERS:
            path = self.home/str(n)
            path.mkdir()
            self.peers[n] = Peer(n, path)
            self.addCleanup(self.peers[n].close)
        self.node = self.peers[A]
        self.keys = [Ed25519PrivateKey.generate() for _ in range(4)]
        self.pins = [k.public_key().public_bytes_raw().hex() for k in self.keys]
        self.data = registry([self.peers[n].public() for n in PEERS])
        self.bundle, self.identity = issue(self.keys, self.data, 1, EPOCH, START)

    def start(self):
        return self.node.run("install", 0, bundle=self.bundle, keys=self.pins, name="two.lab")

    def test_no_session_before_boot(self):
        with self.assertRaisesRegex(Reject, "STATE_UNAVAILABLE"):
            self.node.run("hello", 0, peer=R)
        self.assertEqual(self.start()["resolved"], B)
        self.assertFalse(self.node.core._sessions)
        self.assertFalse(self.node.core._routes)
        with self.assertRaisesRegex(Reject, "NO_AUTHORIZED_ROUTE"):
            self.node.run("probe", 0)

    def test_modified_state_after_signature_fails(self):
        self.bundle["registry"]["links"][0][2] = 0
        with self.assertRaisesRegex(Reject, "STATE_CONFLICT"):
            self.start()
        self.assertIsNone(self.node.core)

    def test_validly_issued_state_with_wrong_local_key_fails(self):
        self.data["registrations"][A-1][0] = digest(b"other key").hex()
        self.bundle, _ = issue(self.keys, self.data, 1, EPOCH, START)
        with self.assertRaisesRegex(Reject, "KEY_REVOKED"):
            self.start()

    def test_proof_for_other_endpoint_fails_before_sessions(self):
        self.bundle["proofs"]["two.lab"] = self.bundle["proofs"]["one.lab"]
        with self.assertRaisesRegex(NameFailure, "ROOT_MISMATCH"):
            self.start()
        self.assertIsNone(self.node.core)

    def test_invalid_update_leaves_no_usable_old_state(self):
        self.start()
        altered = deepcopy(self.data)
        altered["withdrawn"] = [A, B]
        update, _ = issue(self.keys, altered, 2, EPOCH+1, self.identity)
        update["registry"]["withdrawn"] = None
        with self.assertRaisesRegex(Reject, "STATE_CONFLICT"):
            self.node.run("install", 1000, bundle=update)
        with self.assertRaisesRegex(Reject, "STATE_CONFLICT"):
            self.node.run("hello", 1000, peer=S)
