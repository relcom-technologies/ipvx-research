from base64 import b64encode
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from review import DOMAIN, PINS, encode, reserve_cost, review, terms


class ReviewTests(unittest.TestCase):
    def setUp(self):
        # Ephemeral test authority, no account, deployed key or operational permit.
        self.test_key = Ed25519PrivateKey.generate()
        self.inputs = dict(run_id="offline", revision="a"*40, not_before=100, setup_deadline=200,
                           not_after=7400, max_gas_per_call=50, max_fee_per_gas_wei=2, max_total_fee_wei=200,
                           **{name: "b"*64 for name in PINS})

    def envelope(self, *, domain=DOMAIN, **changes):
        raw = encode(dict(terms(self.inputs), **changes))
        return encode(dict(payload=b64encode(raw).decode(),
                           signature=b64encode(self.test_key.sign(domain + raw)).decode()))

    def check(self, doc, **kw):
        return review(doc, **dict(reviewed=self.inputs, public_key=self.test_key.public_key().public_bytes_raw(),
                                  now=100) | kw)

    def test_test_only_authority_and_domain(self):
        self.assertEqual(len(self.check(self.envelope())), 64)
        with self.assertRaises(InvalidSignature):
            self.check(self.envelope(domain=b"IPVX BCP02 isolated run permit v2\0"))
        with self.assertRaises(InvalidSignature):
            self.check(self.envelope(), public_key=Ed25519PrivateKey.generate().public_key().public_bytes_raw())

    def test_signed_changes_cannot_extend_review(self):
        for changed in (dict(chain_id=1), dict(transactions_max=25), dict(one_use=False), dict(value_wei=1),
                        dict(automatic_retry=True), dict(mode="Q"), dict(production=True), dict(max_total_fee_wei=201),
                        dict(not_after=7401), dict(extra=0), dict(fresh_recheck_required=False),
                        *({k: "c"*64} for k in PINS)):
            with self.assertRaisesRegex(ValueError, "mismatch"):
                self.check(self.envelope(**changed))

    def test_time_and_duplicate_keys(self):
        for now in (99, 200, 201):
            with self.assertRaisesRegex(ValueError, "outside"):
                self.check(self.envelope(), now=now)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.check(b'{"payload":"","payload":"","signature":""}')
        with self.assertRaisesRegex(ValueError, "window"):
            terms(dict(self.inputs, not_after=7401))

    def test_no_default_budget_and_no_25th_call(self):
        args = dict(spent=100, calls=23, gas=50, fee_per_gas=2)
        self.assertEqual(reserve_cost(self.inputs, **args), 200)
        for changes in (dict(calls=24), dict(gas=51), dict(spent=101),
                        dict(fee_per_gas=3), dict(spent=-1), dict(calls=True)):
            with self.assertRaises(ValueError):
                reserve_cost(self.inputs, **(args | changes))
        for value in (0, -1, True):
            with self.assertRaisesRegex(ValueError, "limit"):
                terms(dict(self.inputs, max_total_fee_wei=value))
