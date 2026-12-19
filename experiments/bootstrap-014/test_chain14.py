"""Verify the three-height profile with disposable public records."""
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from chain14 import chain
from bootstrap import BODY, DOMAIN, digest
from issuer12 import Issuer
from network import EPOCH, issue, rule
from relay9 import devices
from test_chain12 import fixture


def signed(selectors=(0, 0, 1), times=(0, 3, 4), masks=(15, 14, 13)):
    return fixture(selectors, times, masks)


class ThreeHeights(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = signed()

    def rejected(self, doc, why, source=1):
        keys = {b"prior"}
        with self.assertRaisesRegex(ValueError, why):
            chain(doc, source, keys)
        self.assertEqual(keys, {b"prior"})

    def test_exact_history_in_each_direction(self):
        keys = set()
        for src in (1, 2):
            doc = signed((0, 0, src))
            heads, frames, times, selectors = chain(doc, src, keys)
            self.assertEqual(len(keys), 12*src)
            self.assertEqual(times, {1: 0, 2: 3000, 3: 4000})
            self.assertEqual(selectors, {1: 0, 2: 0, 3: src})
            for h in (1, 2, 3):
                self.assertEqual(heads[h].checkpoint.timestamp, EPOCH+times[h]//1000)
                for r in (3, 4):
                    frame = frames[h, r]
                    self.assertEqual(frame.hex(), doc["updates"][h-1][r-3])
                    self.assertEqual(digest(DOMAIN+frame[22:22+BODY.size]),
                                     heads[h].checkpoint.block_hash)
                for sender in (1, 2):
                    policy = heads[h].connections[rule(sender, 3-sender)]
                    self.assertEqual(policy.status, 2 if h == 3 and sender == src else 1)
            with self.assertRaisesRegex(ValueError, "shared public keys"):
                chain(doc, src, keys)

    def test_disposable_issuer_without_future_heights(self):
        with TemporaryDirectory() as home:
            actors, _ = devices()
            issuer = Issuer(Path(home), actors)
            updates = [issuer.issue(at, src) for at, src in ((0, 0), (3, 0), (4, 2))]
            doc = dict(local=issuer.local.hex(), enrollment=issuer.enrollment.hex(),
                       updates=[[u[r].hex() for r in (3, 4)] for u in updates])
        self.assertEqual(chain(doc, 2, set())[1][3, 4], updates[-1][4])

    def test_valid_signatures_outside_profile(self):
        for times in ((1, 3, 4), (0, 2, 4), (0, 3, 5)):
            self.rejected(signed(times=times), "signed history")
        for masks in ((15, 7, 13), (15, 14, 11)):
            self.rejected(signed(masks=masks), "signed history")
        for selectors in ((0, 0, 0), (0, 0, 2), (0, 1, 1), (1, 0, 1)):
            self.rejected(signed(selectors), "registry commitment")
        self.rejected(self.doc, "registry commitment", source=2)

    def test_signed_h3_must_link_to_h2(self):
        def skipped(keys, data, height, timestamp, prior, **settings):
            if height == 3:
                prior = digest(b"unrelated prior")
            return issue(keys, data, height, timestamp, prior, **settings)

        with patch("test_chain12.issue", skipped):
            doc = signed()
        self.rejected(doc, "signed history")

    def test_exact_copies_and_enrollment(self):
        for offset, copies, why in ((19, (0, 1), "addressed update"),
                                    (22+BODY.size+1, (0, 1), "signature"),
                                    (22+BODY.size+1, (1,), "addressed update"),
                                    (-1, (0, 1), "addressed update")):
            doc = deepcopy(self.doc)
            for i in copies:
                frame = bytearray.fromhex(doc["updates"][-1][i])
                frame[offset] ^= 1
                doc["updates"][-1][i] = frame.hex()
            self.rejected(doc, why)
        enrollment = bytearray.fromhex(self.doc["enrollment"])
        enrollment[-1] ^= 1
        self.rejected(dict(self.doc, enrollment=enrollment.hex()), "enrollment signature")

    def test_shape_and_canonical_encoding(self):
        self.rejected(self.doc, "withdrawn source", source=True)
        self.rejected(dict(self.doc, extra=0), "chain fields")
        rows = self.doc["updates"]
        for bad in (rows[:2], rows+rows[:1], tuple(rows)):
            self.rejected(dict(self.doc, updates=bad), "three heights")
        for copies, why in ((None, "relay updates"), (rows[-1][:1], "relay updates"),
                            (rows[-1][::-1], "addressed update"),
                            ([rows[-1][0], rows[-1][1].upper()], "hex encoding"),
                            ([rows[-1][0], rows[-1][1][:-2]], "field size")):
            self.rejected(dict(self.doc, updates=rows[:2]+[copies]), why)


if __name__ == "__main__":
    unittest.main()
