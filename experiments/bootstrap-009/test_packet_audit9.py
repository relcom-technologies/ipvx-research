"""Unit fixtures approve both heights up front. These do not measure recovery."""
from copy import deepcopy
from secrets import token_bytes
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from packet_audit9 import audit, audit7, digest
from bodies8 import messages
from link_record import challenge
from relay9 import Lab, devices, enroll


def fixture(source, relay):
    keys = {s: Ed25519PrivateKey.generate() for s in range(1, 5)}
    witnesses = b"".join(k.public_key().public_bytes_raw() for k in keys.values())
    actors, pairs = devices()
    device_pins = b"".join(digest(pairs[i:i+64]) for i in range(0, 256, 64))
    local = b"IXP3"+token_bytes(52)+witnesses+device_pins
    pins = audit7.provision.parse(local)
    questions = b"".join(challenge(s, profile=pins.profile) for s in keys)
    enrollment = enroll(actors, local, questions)
    initial, final = messages(local, enrollment, source)
    first = b"".join(bytes([s])+key.sign(initial) for s, key in keys.items())
    entries = {s: (key.sign(initial), key.sign(final)) for s, key in keys.items()
               if s != (1 if source == 1 else 4)}
    rows, frames = audit7.enroll(pins, witnesses+pairs, enrollment)
    pcap = audit7.reconstruct(pins, rows, frames, entries, source)[0]
    with Lab(source, relay, local, actors, enrollment, first) as lab:
        control = lab.unchanged()
    with Lab(source, relay, local, actors, enrollment, first) as lab:
        withdrawn = lab.withdraw(pcap)
    return (source, relay, local, enrollment, first, pcap), control, withdrawn


def flip(raw, index=-1):
    changed = bytearray(raw)
    changed[index] ^= 1
    return bytes(changed)


class PublicPackets(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.args, cls.control, cls.withdrawn = fixture(1, 3)

    def test_both_policies(self):
        for args, sent, held in ((self.args, self.control, self.withdrawn), fixture(2, 4)):
            self.assertEqual(audit(*args, sent, False)["sink_frames"], 2)
            self.assertEqual(audit(*args, held, True)["sink_frames"], 1)

    def test_bind_all_initial_votes_enrollment_and_capture(self):
        for index, position in ((2, -1), (3, -1), (4, 1), (4, -1), (5, -1), (5, 25)):
            args = list(self.args)
            args[index] = flip(args[index], position)
            with self.subTest(index=index, position=position), self.assertRaises(ValueError):
                audit(*args, self.withdrawn, True)

    def test_invalid_claims(self):
        for field, value in (("source", True), ("relay", 4), ("delivered_bytes", False),
                             ("retry_ticket", "SENT"), ("fresh", "EXPIRED"), ("receipt", ""),
                             ("readdressed", 1), ("extra", None), ("release", "SENT"),
                             ("checked_at", 2000000005), ("outputs", [self.withdrawn["queued"]])):
            with self.subTest(field=field), self.assertRaises(ValueError):
                audit(*self.args, dict(self.withdrawn, **{field: value}), True)
        with self.assertRaises(ValueError):
            audit(*self.args, self.control, True)
        with self.assertRaises(ValueError):
            audit(*self.args, self.withdrawn, 1)

    def test_inconsistent_frames_and_ids(self):
        for report, withdrawn in ((self.control, False), (self.withdrawn, True)):
            for field in ("setup", "outputs"):
                for i, raw in enumerate(report[field]):
                    copy = deepcopy(report)
                    copy[field][i] = flip(bytes.fromhex(raw)).hex()
                    with self.subTest(field=field, index=i), self.assertRaises(ValueError):
                        audit(*self.args, copy, withdrawn)
            for field in ("initial_update", "stream_id", "ingress", "queued", "receipt_ingress",
                          "update", "fresh_ingress", "reverse_ingress", "fresh_id", "reverse_id"):
                if field in report:
                    changed = flip(bytes.fromhex(report[field])).hex()
                    with self.subTest(field=field), self.assertRaises(ValueError):
                        audit(*self.args, dict(report, **{field: changed}), withdrawn)

    def test_wrong_session_with_real_signatures(self):
        for field in ("setup", "queued", "ingress"):
            copy = dict(self.withdrawn)
            copy[field] = self.control[field]
            if field == "ingress":
                copy["stream_id"] = self.control["stream_id"]
            with self.subTest(field=field), self.assertRaises(ValueError):
                audit(*self.args, copy, True)
