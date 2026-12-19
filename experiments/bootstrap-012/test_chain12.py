"""Use disposable fixtures to distinguish signature checks from trial constraints."""
from copy import deepcopy
import json
from pathlib import Path
from secrets import token_bytes
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from chain12 import chain
from bootstrap import BODY, DOMAIN, digest
from link_record import challenge, encode, respond
from network import EPOCH, PEERS, issue, registry
import provision


TIMES = (0, 3, 5, 6, 11, 14, 16, 20)
MASKS = (15, 14, 13, 11, 7, 14, 13, 11)


def fixture(selectors, times=TIMES, masks=MASKS):
    witnesses = [Ed25519PrivateKey.generate() for _ in PEERS]
    devices = [(Ed25519PrivateKey.generate(), X25519PrivateKey.generate()) for _ in PEERS]
    pairs = [b"".join(k.public_key().public_bytes_raw() for k in pair) for pair in devices]
    local = (b"IXP3"+token_bytes(52)+b"".join(k.public_key().public_bytes_raw() for k in witnesses)
             + b"".join(map(digest, pairs)))
    p = provision.parse(local)
    rows = [[pair[:32].hex(), pair[32:].hex()] for pair in pairs]
    enrollment = b""
    for n, row, (key, _) in zip(PEERS, rows, devices, strict=True):
        question = challenge(n, profile=p.profile)
        enrollment += question+respond(n, question, row, key, expected_profile=p.profile)
    updates = []
    prior = p.start
    for h, (at, src, mask) in enumerate(zip(times, selectors, masks, strict=True), 1):
        state = registry(rows, [src, 3-src] if src else None)
        bundle, prior = issue(witnesses, state, h, EPOCH+at, prior,
                              profile=p.profile, namespace=p.namespace)
        body = bytes.fromhex(bundle["record"])[:BODY.size]
        votes = b"".join(k.sign(DOMAIN+body) for i, k in enumerate(witnesses) if mask & (1 << i))
        bundle["record"] = (body+bytes([mask])+votes).hex()
        updates.append([encode(n, bundle).hex() for n in (3, 4)])
    return dict(local=local.hex(), enrollment=enrollment.hex(), updates=updates)


class PublicChain(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = fixture([0]*4+[1]*4)

    def rejected(self, doc, reason, source=1):
        keys = set()
        with self.assertRaisesRegex(ValueError, reason):
            chain(doc, source, keys)
        self.assertEqual(keys, set())

    def test_signed_times_and_withdrawals(self):
        keys = set()
        for at in range(3, 8):
            src = 1+at%2
            expected = [0]*(at-1)+[src]*(9-at)
            times = TIMES if src == 1 else (0, 3, 8, 12, 15, 17, 18, 20)
            doc = fixture(expected, times)
            heads, frames, stamps, selectors = chain(doc, src, keys)
            self.assertEqual(len(keys), 12*(at-2))
            self.assertEqual(stamps, {i: t*1000 for i, t in enumerate(times, 1)})
            self.assertEqual(selectors, dict(enumerate(expected, 1)))
            for h in range(1, 9):
                self.assertEqual(heads[h].checkpoint.timestamp, EPOCH+times[h-1])
                for r in (3, 4):
                    self.assertEqual(frames[h, r].hex(), doc["updates"][h-1][r-3])
        with self.assertRaisesRegex(ValueError, "shared public keys"):
            chain(doc, src, keys)

    def test_signed_but_outside_experiment(self):
        for selectors in ([0]*8, [0]*7+[1], [0]+[1]*7, [0, 0, 1, 0]+[1]*4):
            with self.subTest(selectors=selectors):
                self.rejected(fixture(selectors), "withdrawal sequence")
        for times in ((1,)+TIMES[1:], (0, 4)+TIMES[2:], (0, 3, 5, 5, 11, 14, 16, 20),
                      (0, 3, 4, 5, 10, 14, 16, 20)):
            with self.subTest(times=times):
                self.rejected(fixture([0]*4+[1]*4, times), "issuance intervals")
        self.rejected(fixture([0]*4+[1]*4, masks=MASKS[:-1]+(13,)), "signed history")
        self.rejected(self.doc, "registry commitment", source=2)
        previous = Path(__file__).resolve().parent.parent/"bootstrap-011/evidence/chain-1.json"
        self.rejected(json.loads(previous.read_bytes()), "issuance")

    def test_addressed_copies_and_enrollment(self):
        for at, copies, reason in ((19, (0, 1), "addressed update"),
                                   (22+BODY.size+1, (0, 1), "signature"),
                                   (5, (1,), "addressed update"),
                                   (-1, (0, 1), "addressed update")):
            doc = deepcopy(self.doc)
            for i in copies:
                frame = bytearray.fromhex(doc["updates"][3][i])
                frame[at] ^= 1
                doc["updates"][3][i] = frame.hex()
            with self.subTest(at=at):
                self.rejected(doc, reason)
        raw = bytearray.fromhex(self.doc["enrollment"])
        raw[-1] ^= 1
        self.rejected(dict(self.doc, enrollment=raw.hex()), "enrollment signature")

    def test_shape_order_and_duplicates(self):
        self.rejected(self.doc, "withdrawn source", source=True)
        self.rejected(dict(self.doc, plan=[]), "chain fields")
        self.rejected(dict(self.doc, updates=self.doc["updates"][:-1]), "eight heights")
        rows = list(self.doc["updates"])
        for replacement, reason in ((rows[3], "signed history"), (rows[1], "signed history"),
                                    (rows[2][::-1], "addressed update"), (None, "relay updates"),
                                    ([rows[2][0], rows[2][1][:-2]], "field size"),
                                    ([rows[2][0], rows[2][1].upper()], "hex encoding")):
            rows[2] = replacement
            with self.subTest(reason=reason):
                self.rejected(dict(self.doc, updates=rows), reason)


if __name__ == "__main__":
    unittest.main()
