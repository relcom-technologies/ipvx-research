"""Synthetic, already decoded inputs for the checkpoint agreement gate."""
from copy import deepcopy
import unittest

from preflight.checkpoint import check


ROOT = "0x" + "ab" * 32
PREVIOUS = "0x" + "cd" * 32


def responses(root=ROOT, other=ROOT, slot="96", epoch="3"):
    head = {"data": {"root": root, "header": {"message": {"slot": slot}}}}
    point = {"data": {"finalized": {"root": other, "epoch": epoch}}}
    return head, point


class Checkpoint(unittest.TestCase):
    def refused(self, reason, previous=PREVIOUS, **fields):
        self.assertEqual(check(*responses(**fields), previous),
                         dict(stage="checkpoint_disagreement", reason=reason))

    def test_agreement_returns_only_validated_fields(self):
        for epoch in (0, 3, 2**59 - 1):
            slot = epoch * 32
            for h, p in ((slot, epoch), (str(slot), str(epoch)), (slot, str(epoch))):
                head, point = responses(slot=h, epoch=p)
                head["metadata"] = "excluded"
                point["data"]["finalized"]["metadata"] = "excluded"
                before = deepcopy((head, point))
                self.assertEqual(check(head, point, PREVIOUS),
                                 dict(stage="checkpoint_agreement", root=ROOT, slot=slot, epoch=epoch))
                self.assertEqual((head, point), before)

    def test_shape_errors_never_expose_response(self):
        head, point = responses()
        bad = dict(stage="checkpoint_disagreement", reason="invalid_format")
        for value in (None, True, False, "", b"private", [], "private", {}, {"data": None},
                      {"data": {"root": ROOT, "header": {"message": "private"},
                                "finalized": {"root": ROOT}}}):
            self.assertEqual(check(value, point, PREVIOUS), bad)
            self.assertEqual(check(head, value, PREVIOUS), bad)

    def test_all_three_roots_require_canonical_hex(self):
        for value in (None, True, False, "", 1, [], ROOT.encode(), ROOT[:-1], ROOT + "0", ROOT + "\n",
                      ROOT.upper(), "0x" + "A" * 64, "0x" + "g" * 64, "private"):
            for key in ("root", "other", "previous"):
                with self.subTest(field=key, value=value):
                    self.refused("invalid_format", **{key: value})

    def test_exact_unsigned_numbers(self):
        for value in (None, False, True, -1, 3.0, {}, [], "", " 3", "+3", "-0", "03",
                      "3\n", "３", "3.0", "3_2", 2**64, str(2**64), "7" * 5000):
            self.refused("invalid_format", epoch=value)
            self.refused("invalid_format", slot=value)

    def test_root_mismatch_before_slot_or_reuse(self):
        self.refused("root_mismatch", other=PREVIOUS)
        self.refused("root_mismatch", root=PREVIOUS, slot=97)

    def test_epoch_boundary_is_exact_even_within_the_same_epoch(self):
        for slot in (95, 97, 127, 128):
            self.refused("slot_epoch_mismatch", slot=slot)
        self.refused("slot_epoch_mismatch", previous=ROOT, slot=97)
        self.refused("slot_epoch_mismatch", epoch=2**59, slot=0)

    def test_agreed_root_must_differ_from_previous(self):
        self.refused("repeated_root", previous=ROOT)


if __name__ == "__main__":
    unittest.main()
