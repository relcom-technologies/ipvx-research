"""Temporary stores, artificial clocks and test-only keys. No network or wallet."""
from base64 import b64encode
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from bcp.wire import Checkpoint
from decision import Decision, check_copy
from review import DOMAIN, PINS, encode, terms


POINT = Checkpoint(100, b"h"*32, b"s"*32, 500)
START = 1280
BINDING = b"l"*32
CALL = dict(stage="setup", transaction=b"x"*32, gas=50, fee_per_gas=2)
RECEIPT = dict(transaction=b"x"*32, receipt=b"r"*32, status=1, gas_used=20, gas_price=1)


def inputs(point=POINT, start=START, binding=BINDING, **limits):
    key = Ed25519PrivateKey.generate()
    reviewed = dict(run_id="public-fixture", revision="a"*40, not_before=start, setup_deadline=start+400,
                    not_after=start+7600, max_gas_per_call=50, max_fee_per_gas_wei=2, max_total_fee_wei=580,
                    **{name: "b"*64 for name in PINS})
    reviewed.update(light_binding_sha256=binding.hex(), **limits)
    raw = encode(terms(reviewed))
    envelope = encode(dict(payload=b64encode(raw).decode(), signature=b64encode(key.sign(DOMAIN+raw)).decode()))
    return dict(envelope=envelope, reviewed=reviewed, public_key=key.public_key().public_bytes_raw(),
                now=start, binding=binding, checked=point)


def claimed(directory, *args, **kwargs):
    return Decision(directory, **inputs(*args, **kwargs))


class Decisions(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.root / "public-fixture.jsonl"
        self.args = inputs()

    def claim(self, **changes):
        slot = Decision(self.root, **(self.args | changes))
        self.addCleanup(slot.close)
        return slot

    def test_only_one_claim_even_under_contention(self):
        def attempt(_):
            try:
                Decision(self.root, **self.args).close()
            except FileExistsError:
                return False
            return True

        with ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(sum(pool.map(attempt, range(8))), 1)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        # Replacing the approval and its ephemeral authority cannot reuse this run ID.
        with self.assertRaises(FileExistsError):
            claimed(self.root)

    def test_writer_cannot_be_shared_across_threads(self):
        slot = self.claim()
        with ThreadPoolExecutor(max_workers=1) as pool:
            with self.assertRaisesRegex(ValueError, "wrong journal writer"):
                pool.submit(slot.reserve, START, **CALL).result()
        self.assertEqual(len(check_copy(self.path.read_bytes(), slot.tip)), 1)

    def test_crash_after_reservation_does_not_restore_slot(self):
        code = """
import os, sys
sys.path.insert(0, sys.argv[1])
from test_decision import claimed, START, CALL
slot = claimed(sys.argv[2])
tip = slot.reserve(START, **CALL)
print(tip.hex(), flush=True)
os._exit(7)
"""
        result = subprocess.run([sys.executable, "-B", "-c", code, str(Path(__file__).resolve().parent),
                                 str(self.root)], stdout=subprocess.PIPE, timeout=15)
        self.assertEqual(result.returncode, 7)
        rows = check_copy(self.path.read_bytes(), bytes.fromhex(result.stdout.decode()))
        self.assertEqual([r["event"] for r in rows], ["claim", "reserve"])
        self.assertEqual(rows[-1]["upper_wei"], 100)
        with self.assertRaises(FileExistsError):
            self.claim()

    def test_binding_clock_and_checkpoint_before_claim(self):
        for changes in (dict(binding=b"d"*32), dict(checked=replace(POINT, timestamp=START+6)),
                        dict(checked=replace(POINT, timestamp=0), now=START+400),
                        dict(checked=replace(POINT, block_hash=bytes(32)))):
            with self.assertRaises(ValueError):
                self.claim(**changes)
        with self.assertRaisesRegex(ValueError, "age"):
            claimed(self.root, POINT, 2301)
        self.assertFalse(self.path.exists())

    def test_wrong_directory_mode_and_symlink(self):
        self.root.chmod(0o750)
        with self.assertRaisesRegex(ValueError, "directory"):
            self.claim()
        self.root.chmod(0o700)
        self.path.symlink_to(self.root / "other")
        with self.assertRaises(FileExistsError):
            self.claim()
        self.assertFalse((self.root / "other").exists())

    def test_torn_first_write_consumes_slot(self):
        with patch("decision.os.write", return_value=2), self.assertRaisesRegex(ValueError, "short write"):
            self.claim()
        with self.assertRaises(FileExistsError):
            self.claim()

    def test_failed_sync_closes_before_returning_reservation(self):
        slot = self.claim()
        claim = slot.tip
        with patch("decision.os.fsync", side_effect=OSError), self.assertRaises(OSError):
            slot.reserve(START, **CALL)
        self.assertEqual(slot.tip, claim)
        with self.assertRaisesRegex(ValueError, "closed"):
            slot.reserve(START, **CALL)
        with self.assertRaises(FileExistsError):
            self.claim()

    def test_unknown_outcome_blocks_all_further_work(self):
        slot = self.claim()
        slot.reserve(START, **CALL)
        with self.assertRaisesRegex(ValueError, "outstanding"):
            slot.reserve(START, **(CALL | dict(transaction=b"z"*32)))
        with self.assertRaisesRegex(ValueError, "closed"):
            slot.included(START, **RECEIPT)

    def test_inclusion_does_not_refund_an_unknown_or_mismatched_call(self):
        for i, change in enumerate((dict(status=0), dict(status=True), dict(transaction=b"z"*32),
                                    dict(gas_used=51), dict(gas_price=3), dict(receipt=b""))):
            with self.subTest(change=change):
                slot = claimed(self.root, run_id=f"run-{i}")
                slot.reserve(START, **CALL)
                with self.assertRaises(ValueError):
                    slot.included(START, **(RECEIPT | change))
                with self.assertRaisesRegex(ValueError, "closed"):
                    slot.included(START, **RECEIPT)
                rows = check_copy((self.root / f"run-{i}.jsonl").read_bytes(), slot.tip)
                self.assertEqual(rows[-1]["upper_wei"], 100)

    def test_reservation_limits_and_replay(self):
        for i, (when, change) in enumerate(((START, {}), (START-1, dict(transaction=b"z"*32)),
                                            (START, dict(stage="N07b")), (START+400, {}),
                                            (START, dict(transaction=b"z"*32)))):
            with self.subTest(index=i):
                slot = claimed(self.root, run_id=f"other-{i}", max_total_fee_wei=119)
                slot.reserve(START, **CALL)
                slot.included(START, **RECEIPT)
                with self.assertRaises(ValueError):
                    slot.reserve(when, **(CALL | change))
                self.assertEqual(len((self.root / f"other-{i}.jsonl").read_bytes().splitlines()), 3)

    def test_stage_changes_need_advanced_state_and_setup_deadline(self):
        for i in range(5):
            slot = claimed(self.root, run_id=f"test-{i}")
            for n in range(21):
                tx = sha256(bytes([n])).digest()
                slot.reserve(START, **(CALL | dict(transaction=tx)))
                slot.included(START, **(RECEIPT | dict(transaction=tx)))
            gate = dict(stage="setup", point=Checkpoint(101, b"p"*32, b"r"*32, 884), evidence=b"e"*32)
            if i == 0:
                with self.assertRaisesRegex(ValueError, "outstanding"):
                    slot.reserve(START+400, **(CALL | dict(stage="N07b")))
            elif i == 1:
                with self.assertRaisesRegex(ValueError, "advance"):
                    slot.observed(START+384, **(gate | dict(point=POINT)))
            elif i == 2:
                with self.assertRaisesRegex(ValueError, "setup deadline"):
                    slot.observed(START+400, **gate)
            else:
                slot.observed(START+384, **gate)
                with self.assertRaises(ValueError):
                    slot.reserve(START+399 if i == 3 else START+7600, **(CALL | dict(stage="N07b")))

    def test_copy_check_requires_external_tip(self):
        slot = self.claim()
        slot.reserve(START, **CALL)
        slot.included(START, **RECEIPT)
        copy = self.path.read_bytes()
        rows = check_copy(copy, slot.tip)
        self.assertEqual(rows[-1]["spent_wei"], 20)
        lines = copy.splitlines(keepends=True)
        for altered in (copy[:-1], copy.replace(b"claim", b"braid"), b"".join(lines[1:]),
                        b"".join(lines[:-1]), copy + lines[-1], copy.replace(b'"spent_wei":20', b'"spent_wei":21')):
            with self.assertRaises(ValueError):
                check_copy(altered, slot.tip)
