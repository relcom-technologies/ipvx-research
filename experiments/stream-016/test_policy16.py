"""Offline IXR4 vectors built without the STREAM-016 issuer or relay."""
from dataclasses import replace
from hashlib import sha256
from struct import pack
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from check_policy import verify
import sites
from bcp.state import StateView
from policy import Gate, PUBLIC
from topology import NOW, PROFILE, connection, state_root


CONTEXTS = (sha256(b"primary").digest(), sha256(b"alternate").digest())
SIGNER = Ed25519PrivateKey.from_private_bytes(sha256(b"IPvX/STREAM-004/issuer").digest())


def sign(body):
    return body+SIGNER.sign(b"IPvX/STREAM-004/revision\0"+body)


def record(source, change="base", *, contexts=CONTEXTS, extra_edge=False, fault="final"):
    packet = sites.initial(source, fault).packet
    base = packet.checkpoint
    revision = 1 if change == "base" else 2
    rules = dict(packet.connections)
    edges = dict(packet.edges)
    if extra_edge:
        key = next(iter(edges))
        edges[key] = replace(edges[key], cost=20)
    body = b"IXR4"+PROFILE+base.encode()+bytes([source])+b"".join(contexts)
    projections = b""
    for direction, sender in (("data", source), ("ack", 3-source)):
        key = connection(sender, 3-sender)
        value = 2 if change == direction else 1
        rules[key] = replace(rules[key], version=value, status=value)
        projections += key+pack(">QB", value, value)
    root = state_root(packet.nodes, edges, rules)
    predecessor = PROFILE if revision == 1 else base.block_hash
    point = pack(">Q32s32sQ", revision, sha256(predecessor+root).digest(), root, NOW)
    return sign(body+pack(">Q", revision)+point+projections)


class PolicyTest(unittest.TestCase):
    def test_matrix(self):
        for source in (1, 2):
            base = record(source)
            for mode, change, expected in (
                ("same", "base", (1, "RELEASE", [True, True])),
                ("missed", "data", (1, "RELEASE", [True, True])),
                ("keep", "keep", (2, "STALE_SCOPE", [True, True])),
                ("data", "data", (2, "POLICY_DENIED", [False, True])),
                ("ack", "ack", (2, "POLICY_DENIED", [True, False])),
            ):
                with self.subTest(source=source, mode=mode):
                    issued = record(source, change)
                    observed = base if mode == "missed" else issued
                    result = verify(source, CONTEXTS, base, issued, observed, mode, 5_200_000)
                    self.assertEqual(result, expected)
                    self.assertTrue(all(type(r) is bool for r in result[2]))

    def test_otherwise_valid_signed_root(self):
        for source in (1, 2):
            base = record(source)
            checkpoint = sites.initial(source, "final").packet.checkpoint.encode()
            for mode in ("data", "ack", "missed"):
                with self.subTest(source=source, mode=mode):
                    change = "data" if mode == "missed" else mode
                    wrong = record(source, change, extra_edge=True)
                    gate = Gate(source, CONTEXTS, checkpoint, PUBLIC)
                    self.assertEqual(gate.install(base), "base")
                    self.assertEqual(gate.install(wrong), change)
                    observed = base if mode == "missed" else wrong
                    with self.assertRaisesRegex(ValueError, "reconstructed checkpoint"):
                        verify(source, CONTEXTS, base, wrong, observed, mode, 5_000_000)

    def test_signed_fields(self):
        base, data = record(1), record(1, "data")
        # Flip the first byte of each IXR4 field separately and sign the altered body.
        for offset in (0, 4, 36, 116, 117, 149, 181, 189, 269, 301, 309, 310, 342, 350):
            with self.subTest(offset=offset):
                body = bytearray(data[:-64])
                body[offset] ^= 1
                wrong = sign(bytes(body))
                with self.assertRaises(ValueError):
                    verify(1, CONTEXTS, base, wrong, wrong, "data", 2_500_000)

    def test_mixed_trials_and_modes(self):
        base, data, ack = record(1), record(1, "data"), record(1, "ack")
        other = record(1, "data", contexts=(CONTEXTS[0], sha256(b"other").digest()))
        for mode, issued, observed in (
            ("same", base, data), ("same", data, base),
            ("missed", data, data), ("missed", base, base), ("missed", ack, base),
            ("data", other, other), ("data", data, base), ("data", data, ack),
            ("ack", data, data), ("keep", ack, ack), ("bad", base, base),
        ):
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                verify(1, CONTEXTS, base, issued, observed, mode, 3_000_000)

    def test_opening_scope(self):
        for raw in (record(2), record(1, fault="prefix7"), record(1, contexts=CONTEXTS[::-1])):
            with self.assertRaisesRegex(ValueError, "opening scope"):
                verify(1, CONTEXTS, raw, raw, raw, "same", 3_000_000)

    def test_lengths_and_signatures(self):
        base, data = record(1), record(1, "data")
        for raw in (base, data):
            for bad in (raw[:-1], raw+b"x", raw[:-1]+bytes([raw[-1] ^ 1]), bytearray(raw)):
                with self.assertRaises(ValueError):
                    if raw == base:
                        verify(1, CONTEXTS, bad, bad, bad, "same", 3_000_000)
                    else:
                        verify(1, CONTEXTS, base, bad, base, "missed", 5_000_000)
        with self.assertRaises(ValueError):
            verify(1, CONTEXTS, base, data, bytearray(data), "data", 3_000_000)

    def test_inputs(self):
        base = record(1)
        for source in (0, True, 3):
            with self.assertRaises(ValueError):
                verify(source, CONTEXTS, base, base, base, "same", 0)
        for contexts in (list(CONTEXTS), CONTEXTS[:1], CONTEXTS[:1]*2,
                         (bytes(32), CONTEXTS[1]), (b"x", CONTEXTS[1])):
            with self.assertRaisesRegex(ValueError, "ordered contexts"):
                verify(1, contexts, base, base, base, "same", 0)
        for at in (True, -1, 1.0, 6_700_000):
            with self.assertRaises(ValueError):
                verify(1, CONTEXTS, base, base, base, "same", at)

    def test_both_sizes_both_directions_at_actor_time(self):
        base, data = record(2), record(2, "data")
        checks, paths = [], []
        check, authorize = StateView.check, StateView.authorize_path

        def checked(view, profile, checkpoint, now):
            checks.append((view.latest.checkpoint.number, now))
            return check(view, profile, checkpoint, now)

        def authorized(view, path, edges, **kwargs):
            paths.append((view.latest.checkpoint.number, path, kwargs["traffic"], kwargs["size"]))
            return authorize(view, path, edges, **kwargs)

        with patch.object(StateView, "check", checked), patch.object(StateView, "authorize_path", authorized):
            verify(2, CONTEXTS, base, data, data, "data", 4_959_680)
        self.assertEqual(checks, [(1, NOW+7), (2, NOW+7)])
        alt = sites.expected(2, "final")[1]
        self.assertCountEqual(paths, [(rev, path, traffic, size)
                                     for rev in (1, 2)
                                     for traffic, path, sizes in ((0, alt, (144, 1308)),
                                                                  (1, alt[::-1], (186, 60)))
                                     for size in sizes])


if __name__ == "__main__":
    unittest.main()
