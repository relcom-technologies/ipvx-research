"""Local BOOTSTRAP-016 registry transition checks."""
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
import sys
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent/"bootstrap-014")]
from rotation16 import _issue, make, verify_fourth
from chain14 import chain
from bootstrap import DOMAIN, Pins, validate
from network import EPOCH, commitment, registry, resolve, rule, view
from relay9 import devices
import provision


def public_keys(pair):
    return b"".join(k.public_key().public_bytes_raw() for k in pair)


def expected(raw, source):
    rows = [[raw[i:i+32].hex(), raw[i+32:i+64].hex()] for i in range(383, 639, 64)]
    state = registry(rows, [source, 3-source])
    state.update(schema="BOOTSTRAP-016", epochs=[2 if i == source+2 else 1 for i in range(1, 5)])
    return state


def changed(raw, offset):
    return raw[:offset]+bytes([raw[offset] ^ 1])+raw[offset+1:]


class Transition(unittest.TestCase):
    def test_both_withdrawals(self):
        for source in (1, 2):
            with self.subTest(source=source):
                doc, actors, pair = make(source)
                self.assertEqual(set(doc), {"local", "enrollment", "updates", "pin", "fourth"})
                raw = bytes.fromhex(doc.pop("fourth"))
                pin = sha256(public_keys(pair)).digest()
                self.assertEqual(doc.pop("pin"), pin.hex())
                heads, frames, _, _ = chain(doc, source, set())
                local, relay = bytes.fromhex(doc["local"]), source+2
                previous = frames[3, relay]
                old, new = heads[3], verify_fourth(local, relay, pin, previous, raw)
                self.assertEqual(raw[639:], previous[639:])
                self.assertEqual(new.checkpoint.state_root, commitment(expected(raw, source)))
                self.assertEqual(new.checkpoint.number, 4)
                self.assertEqual(new.checkpoint.timestamp, EPOCH+5)
                self.assertEqual(new.profile, old.profile)
                self.assertEqual(new.connections, old.connections)
                for slot, node in old.nodes.items():
                    self.assertEqual(node.signing_key+node.encryption_key, public_keys(actors[slot]))
                    if slot == relay:
                        keys = public_keys(pair)
                        node = replace(node, signing_key=keys[:32], encryption_key=keys[32:], epoch=2)
                    self.assertEqual(new.nodes[slot], node)
                for key, edge in old.edges.items():
                    self.assertEqual(new.edges[key], replace(edge,
                        source_epoch=2 if edge.source == relay else 1,
                        destination_epoch=2 if edge.destination == relay else 1))

                p = provision.parse(local)
                head = validate(Pins(p.profile, 0, p.start, p.witnesses), raw[22:383])
                self.assertEqual(resolve(head, new, "one.lab", raw[639:789].hex(), EPOCH+5), 1)
                self.assertEqual(resolve(head, new, "two.lab", raw[789:].hex(), EPOCH+5), 2)
                current = view(new, new)
                current.check(new.profile, new.checkpoint, EPOCH+5)

                def route(a, epoch):
                    b = 3-a
                    cid = rule(a, b)
                    current.authorize_path((a, relay, b), [(rule(a, relay), 1), (rule(relay, b), 1)],
                        epochs=(1, epoch, 1), connection=(cid, new.connections[cid].version),
                        traffic=0, size=1, max_hops=2)

                route(3-source, 2)
                with self.assertRaisesRegex(ValueError, "POLICY_DENIED"):
                    route(source, 2)
                with self.assertRaisesRegex(ValueError, "KEY_REVOKED"):
                    route(3-source, 1)
                with self.assertRaisesRegex(ValueError, "KEY_REVOKED"):
                    view(old, new).node(relay)

    def setUp(self):
        self.witnesses = tuple(Ed25519PrivateKey.generate() for _ in range(4))
        pair = Ed25519PrivateKey.generate(), X25519PrivateKey.generate()
        doc = _issue(1, devices()[0], self.witnesses, pair)
        self.local, self.pin, self.raw = (bytes.fromhex(doc[k]) for k in ("local", "pin", "fourth"))
        self.previous = bytes.fromhex(doc["updates"][2][0])

    def sign(self, raw):
        signatures = b"".join(self.witnesses[i].sign(DOMAIN+raw[22:190]) for i in (0, 1, 3))
        return raw[:191]+signatures+raw[383:]

    def test_envelopes_signatures_and_support(self):
        for index in (3, 4):
            raw = self.previous if index == 3 else self.raw
            for offset in (0, 14, 18, 19, 21, 190, 191, 255, 319, 383, 638, 639, 938):
                with self.subTest(height=index, offset=offset), self.assertRaises(ValueError):
                    inputs = [self.local, 3, self.pin, self.previous, self.raw]
                    inputs[index] = changed(raw, offset)
                    verify_fourth(*inputs)
        for bad in (self.raw[:-1], self.raw+b"0", self.previous):
            with self.assertRaises(ValueError):
                verify_fourth(self.local, 3, self.pin, self.previous, bad)
        for pin in (b"", bytes(32), changed(self.pin, 0)):
            with self.assertRaises(ValueError):
                verify_fourth(self.local, 3, pin, self.previous, self.raw)

    def test_other_signed_statements(self):
        for offset in (26, 65, 73, 74, 138, 158):
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                verify_fourth(self.local, 3, self.pin, self.previous, self.sign(changed(self.raw, offset)))
        for patch in (dict(epochs=[1]*4), dict(epochs=[1, 1, 1, 2]), dict(schema="STACK-001"),
                      dict(withdrawn=None), dict(withdrawn=[2, 1])):
            state = expected(self.raw, 1)
            state.update(patch)
            raw = self.sign(self.raw[:106]+commitment(state)+self.raw[138:])
            with self.subTest(patch=patch), self.assertRaisesRegex(ValueError, "registry commitment"):
                verify_fourth(self.local, 3, self.pin, self.previous, raw)

    def test_changed_device_or_reused_key_even_with_approval(self):
        old = [self.previous[i:i+32] for i in range(383, 639, 32)]
        witnesses = [self.local[i:i+32] for i in range(56, 184, 32)]
        for offset in (383, 447, 511, 543, 575):
            relay_key = offset in (511, 543)
            reason = "distinct public keys" if relay_key else "other device changed"
            if relay_key:
                other = self.raw[543:575] if offset == 511 else self.raw[511:543]
                choices = old+witnesses+[other, bytes(32)]
            else:
                choices = [public_keys((Ed25519PrivateKey.generate(),))]
            for key in choices:
                raw = self.raw[:offset]+key+self.raw[offset+32:]
                raw = self.sign(raw[:106]+commitment(expected(raw, 1))+raw[138:])
                with self.subTest(offset=offset), self.assertRaisesRegex(ValueError, reason):
                    verify_fourth(self.local, 3, sha256(raw[511:575]).digest(), self.previous, raw)


if __name__ == "__main__":
    unittest.main()
