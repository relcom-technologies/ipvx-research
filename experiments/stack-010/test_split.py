"""Check both source authenticity and actual separation of the two test groups."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from verify_split import review, verify
from local_lab import configuration, issue, registry, EPOCH
from local_peer import LocalPeer
from peer import Peer
from bootstrap import Port
from link_record import accept, encode, keys
from network import digest

SPLIT = Path(__file__).resolve().parent/"split"


class Split(unittest.TestCase):
    def test_signed_hellos(self):
        with patch("socket.socket", side_effect=AssertionError("network")):
            result = verify(SPLIT)
        self.assertEqual(result["profile_mismatches"], 8)
        self.assertEqual(result["signed_hellos"], 8)
        self.assertEqual(result["other_frames"], 0)

    def test_false_refusals_and_signatures(self):
        r = json.loads((SPLIT/"report.json").read_bytes())
        local, relays, issuer, data = [(SPLIT/name).read_bytes() for name in
                                     ("local.bin", "relays.bin", "boot.pcap", "transfer.pcap")]
        for edit in (lambda bad: bad["refusals"].pop(),
                     lambda bad: bad["refusals"][0].__setitem__(2, "AUTH_FAILED"),
                     lambda bad: bad["link_deltas"]["ix13"].__setitem__(0, 2)):
            bad = deepcopy(r)
            edit(bad)
            with self.assertRaises(ValueError):
                review(bad, local, relays, issuer, data)
        with self.assertRaises(ValueError):
            review(r, local, local, issuer, data)
        # Rehash the PCAP after changing one signature on each sender.
        for i in range(8):
            wire = bytearray(data)
            wire[24+298*(i+1)-1] ^= 1
            r["pcap_sha256"] = sha256(wire).hexdigest()
            with self.assertRaises(InvalidSignature):
                review(r, local, relays, issuer, bytes(wire))


class LocalActor(unittest.TestCase):
    def setUp(self):
        work = self.enterContext(tempfile.TemporaryDirectory())
        self.actors = []
        for n in range(1, 5):
            # No socket creation. Bind the real Python enrollment and
            # checkpoint checks to four in-memory, disposable device keys.
            actor = LocalPeer.__new__(LocalPeer)
            Peer.__init__(actor, n, work)
            actor.enrolled = False
            self.addCleanup(actor.close)
            self.actors.append(actor)
        self.a = self.actors[0]
        self.witnesses = [Ed25519PrivateKey.generate() for _ in range(4)]
        self.rows = [actor.public() for actor in self.actors]
        self.raw = configuration([key.public_key().public_bytes_raw().hex() for key in self.witnesses],
                                 [actor.run("pin", 0) for actor in self.actors])

    def test_pre_enrollment_only(self):
        a = self.a
        with self.assertRaisesRegex(ValueError, "missing local"):
            a.run("enroll", 0)
        foreign = self.raw[:184]+digest(b"foreign")+self.raw[216:]
        with self.assertRaisesRegex(ValueError, "local device"):
            a.run("provision", 0, local=foreign.hex())
        self.assertIsNone(a.local)
        self.assertIsNone(a.core)
        b = self.actors[1]
        b.run("provision", 0, local=self.raw.hex())
        with self.assertRaisesRegex(ValueError, "provisioning order"):
            b.run("provision", 0, local=self.raw.hex())
        with self.assertRaisesRegex(ValueError, "local pins"):
            b.initial_pins({"pins": []})

    def test_validly_signed_other_roster(self):
        a = self.a
        a.run("provision", 0, local=self.raw.hex())
        a.port = Port(a.path, a.initial_pins({}), provision=True)
        changed = deepcopy(self.rows)
        changed[2], changed[3] = changed[3], changed[2]
        self.assertEqual(digest(keys(changed[0])), a.local.devices[0])
        bundle, _ = issue(self.witnesses, registry(changed), 1, EPOCH, a.local.start,
                          profile=a.local.profile, namespace=a.namespace)
        verified = accept(a.port, 1, encode(1, bundle), now=EPOCH, trusted=True, namespace=a.namespace)
        self.assertEqual(verified, bundle)
        with self.assertRaisesRegex(ValueError, "device roster"):
            a.install(verified)
        self.assertIsNone(a.core)
