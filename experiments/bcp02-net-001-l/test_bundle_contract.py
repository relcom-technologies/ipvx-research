"""Source-derived response shapes, without network, daemon or wallets."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from preflight import beacon, bundle_contract as contract, fetch, launch
from test_beacon import EPOCH, PREVIOUS, ROOT, UTC, synthetic


def bundle(epoch=EPOCH):
    # Synthetic values. Field names and order match the two pinned Go encoders.
    current = synthetic(epoch+2)[1]["data"]["finalized"]
    previous = synthetic(epoch+1)[1]["data"]["finalized"]
    finalized = synthetic(epoch)[1]["data"]["finalized"]
    def pair(point):
        return dict(epoch=point["epoch"], root=point["root"])
    frame = dict(data=dict(finalized=pair(finalized), current_justified=pair(current),
                           previous_justified=pair(previous)))
    return fetch._decode(json.dumps(frame, separators=(",", ":")).encode())


class BundleContract(unittest.TestCase):
    def setUp(self):
        self.head, self.strict = synthetic()
        self.value = bundle()

    def screen(self, value=None, *, utc=UTC+800, previous=PREVIOUS):
        return beacon.assess_bundle(self.head, self.value if value is None else value, previous, utc)

    def test_same_root_different_assertions(self):
        original = deepcopy(self.value)
        match = beacon.assess(self.head, self.strict, PREVIOUS, UTC+800)
        self.assertEqual(match["root"], ROOT)
        self.assertEqual(self.screen(), match)
        self.assertEqual(beacon.assess(self.head, self.value, PREVIOUS, UTC+800)["reason"], "invalid_format")
        self.assertEqual(self.screen(self.strict)["reason"], "invalid_bundle")
        self.assertEqual(self.value, original)

    def test_envelopes_cannot_be_mixed(self):
        for name in ("execution_optimistic", "finalized", "version", "unknown"):
            for value in (True, False, None, "false"):
                self.assertEqual(self.screen({**self.value, name: value})["reason"], "invalid_bundle")
        for k in contract.ORDER:
            frame = bundle()
            del frame["data"][k]
            self.assertEqual(self.screen(frame)["stage"], "checkpoint_disagreement")
            for bad in (None, {}, 1, [], {"root": ROOT}, {"epoch": str(EPOCH)}):
                frame["data"][k] = bad
                self.assertEqual(self.screen(frame)["stage"], "checkpoint_disagreement")
        self.value["data"]["other"] = {}
        self.assertEqual(self.screen()["reason"], "invalid_bundle")

    def test_pairs_are_chronological_and_canonical(self):
        for name, changes in (("current_justified", {"epoch": str(EPOCH)}),
                              ("previous_justified", {"epoch": str(EPOCH)}),
                              ("current_justified", {"epoch": str(EPOCH+3)}),
                              ("previous_justified", {"epoch": EPOCH+1}),
                              ("previous_justified", {"epoch": "0"+str(EPOCH+1)}),
                              ("current_justified", {"root": "0x"+"00"*32}),
                              ("current_justified", {"epoch": str(1 << 64)}),
                              ("current_justified", {"root": ROOT.upper()}),
                              ("current_justified", {"extra": 1})):
            frame = bundle()
            frame["data"][name].update(changes)
            self.assertEqual(self.screen(frame)["reason"], "invalid_bundle", changes)
        # A repeated justification must be the same point.
        data = self.value["data"]
        data["previous_justified"] = data["finalized"].copy()
        self.assertEqual(self.screen()["root"], ROOT)

    def test_original_agreement_rules_still_apply(self):
        for delta, relation in ((-1, "point_behind"), (1, "point_ahead")):
            self.assertEqual(self.screen(bundle(EPOCH+delta)), dict(stage="checkpoint_disagreement",
                             reason="root_mismatch", relation=relation))
        self.assertEqual(self.screen(previous=ROOT)["reason"], "repeated_root")
        self.assertEqual(self.screen(utc=UTC-1)["reason"], "future_checkpoint")
        self.assertEqual(self.screen(utc=UTC+1209601)["reason"], "stale_checkpoint")
        self.value["data"]["finalized"]["epoch"] = str(EPOCH-1)
        self.assertEqual(self.screen()["reason"], "slot_epoch_mismatch")

    def test_no_substitute_for_header_verification(self):
        for k in ("execution_optimistic", "finalized", "canonical"):
            obj = self.head["data"] if k == "canonical" else self.head
            old = obj.pop(k)
            self.assertEqual(self.screen()["reason"], "invalid_format")
            obj[k] = not old
            self.assertEqual(self.screen()["stage"], "checkpoint_disagreement")
            obj[k] = old
        self.head["data"]["header"]["message"]["state_root"] = PREVIOUS
        self.assertEqual(self.screen()["reason"], "header_root_mismatch")

    def test_explicit_contract_must_match_pinned_bytes_and_sources(self):
        protocol, _ = launch.references()
        self.assertEqual(sha256(contract.MANIFEST.read_bytes()).hexdigest(), contract.SHA256)
        self.assertEqual(contract.verify(contract.SHA256, protocol), "NET-001-L/two-source-bundle/1")
        for k in (None, False, "", "0"*64, contract.SHA256.upper()):
            with self.assertRaisesRegex(launch.Refused, "unknown_checkpoint_contract"):
                contract.verify(k, protocol)
        with patch.object(contract, "MANIFEST", Path(__file__)):
            with self.assertRaisesRegex(launch.Refused, "checkpoint_contract_changed"):
                contract.verify(contract.SHA256, protocol)
        protocol["helios"]["checkpoint_sources"].reverse()
        with self.assertRaisesRegex(launch.Refused, "checkpoint_contract_changed"):
            contract.verify(contract.SHA256, protocol)
