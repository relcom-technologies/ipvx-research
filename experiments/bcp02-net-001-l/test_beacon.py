"""Synthetic decoded Sepolia responses for the offline candidate screen."""
from copy import deepcopy
from hashlib import sha256
from struct import pack
import unittest

from preflight.beacon import assess


EPOCH = 369659
UTC = 1655733600 + EPOCH * 32 * 12
PREVIOUS = "0x" + "cd" * 32
ROOT = "0x4f8bb470a53e1e8adc17cc6846b508450b48f4c72c5585443156a1fcc3f8283c"


def synthetic(epoch=EPOCH):
    """Build fresh independent decoded objects, with no BLS or network dependency."""
    slot = epoch * 32
    proposer = 0x0102030405060708
    parent, state, body = (bytes([i])*32 for i in (0x11, 0x22, 0x33))

    def digest(pair):
        return sha256(pair).digest()

    left = digest(digest(pack("<Q24xQ24x", slot, proposer)) + digest(parent + state))
    right = digest(digest(body + bytes(32)) + digest(bytes(64)))
    root = "0x" + digest(left + right).hex()
    message = dict(slot=str(slot), proposer_index=str(proposer), parent_root="0x"+parent.hex(),
                   state_root="0x"+state.hex(), body_root="0x"+body.hex())
    header = dict(message=message, signature="0x"+"44"*96)
    head = dict(finalized=True, execution_optimistic=False,
                data=dict(root=root, canonical=True, header=header))
    point = dict(finalized=True, execution_optimistic=False,
                 data=dict(finalized=dict(root=root, epoch=str(epoch))))
    return head, point


class Beacon(unittest.TestCase):
    def refused(self, head, point, reason, *, previous=PREVIOUS, utc=UTC, **detail):
        self.assertEqual(assess(head, point, previous, utc),
                         dict(stage="checkpoint_disagreement", reason=reason, **detail))

    def test_fixed_header_and_closed_age_interval(self):
        head, point = synthetic()
        self.assertEqual(head["data"]["root"], ROOT)
        head["metadata"] = "excluded"
        point["data"]["metadata"] = "excluded"
        before = deepcopy((head, point))
        for age in (0, 1, 1209600):
            self.assertEqual(assess(head, point, PREVIOUS, UTC + age),
                             dict(stage="checkpoint_agreement", root=ROOT, epoch=EPOCH,
                                  slot=11829088))
        self.assertEqual((head, point), before)
        self.refused(head, point, "future_checkpoint", utc=UTC-1)
        self.refused(head, point, "stale_checkpoint", utc=UTC+1209601)
        for value in (None, -1, True, str(UTC), float(UTC)):
            self.refused(head, point, "invalid_format", utc=value)

    def test_decimal_wire_fields(self):
        head, point = synthetic(EPOCH+1)
        message = head["data"]["header"]["message"]
        self.assertEqual(assess(head, point, PREVIOUS, UTC+384)["stage"], "checkpoint_agreement")
        for data, key in ((message, "slot"), (message, "proposer_index"),
                          (point["data"]["finalized"], "epoch")):
            original = data[key]
            data[key] = int(original)
            self.refused(head, point, "invalid_format", utc=UTC+384)
            data[key] = original

    def test_signature_shape_only(self):
        head, point = synthetic()
        header = head["data"]["header"]
        signature = header.pop("signature")
        self.refused(head, point, "invalid_format")
        for bad in (None, True, [], signature[:-2], signature+"00", "0x"+"gg"*96):
            header["signature"] = bad
            self.refused(head, point, "invalid_format")
        header["signature"] = "0x"+"55"*96
        self.assertEqual(assess(head, point, PREVIOUS, UTC)["root"], ROOT)

    def test_disagreement_priority_and_redacted_relation(self):
        for delta, relation in ((-1, "point_behind"), (1, "point_ahead"), (0, "same_boundary")):
            head, point = synthetic()
            point["data"]["finalized"].update(root=PREVIOUS, epoch=EPOCH+delta)
            del head["finalized"]
            self.refused(head, point, "root_mismatch", previous=ROOT, relation=relation)
            self.refused(head, point, "invalid_format", previous="invalid")
        head, point = synthetic()
        head["data"]["header"]["message"]["slot"] = str(EPOCH*32+1)
        self.refused(head, point, "slot_epoch_mismatch", previous=ROOT)
        head, point = synthetic()
        point["execution_optimistic"] = True
        self.refused(head, point, "repeated_root", previous=ROOT)

    def test_zero_candidate(self):
        self.refused(*synthetic(0), "zero_checkpoint")
        head, point = synthetic()
        head["data"]["root"] = point["data"]["finalized"]["root"] = "0x"+"00"*32
        self.refused(head, point, "zero_checkpoint")

    def test_strict_source_flags(self):
        head, point = synthetic()
        for source, key, reason in ((head, "finalized", "header_not_finalized"),
                                    (point, "finalized", "point_not_finalized"),
                                    (head, "execution_optimistic", "header_optimistic"),
                                    (point, "execution_optimistic", "point_optimistic"),
                                    (head["data"], "canonical", "header_not_canonical")):
            with self.subTest(reason=reason):
                valid = source.pop(key)
                self.refused(head, point, "invalid_format")
                for bad in (None, int(valid), str(valid), [], {}):
                    source[key] = bad
                    self.refused(head, point, "invalid_format")
                source[key] = not valid
                self.refused(head, point, reason)
                source[key] = valid

    def test_header_shape_and_ssz_binding(self):
        head, point = synthetic()
        message = head["data"]["header"]["message"]
        for key in ("proposer_index", "parent_root", "state_root", "body_root"):
            with self.subTest(field=key):
                original = message.pop(key)
                self.refused(head, point, "invalid_format")
                bad_values = ((True, "01", -1, 1 << 64, "1"*5000) if key == "proposer_index"
                              else (None, ROOT.upper(), ROOT[:-1], ROOT+"00", "0x"+"gg"*32))
                for value in bad_values:
                    message[key] = value
                    self.refused(head, point, "invalid_format")
                message[key] = str((1 << 64)-1) if key == "proposer_index" else ROOT
                self.refused(head, point, "header_root_mismatch")
                message[key] = original
        head["data"]["root"] = point["data"]["finalized"]["root"] = "0x"+"ab"*32
        self.refused(head, point, "header_root_mismatch")


if __name__ == "__main__":
    unittest.main()
