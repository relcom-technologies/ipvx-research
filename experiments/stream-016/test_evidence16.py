"""Mutations of the retained first series. No timed workers are launched."""
from contextlib import contextmanager
import json
from pathlib import Path
import shutil
import tempfile
import unittest

import verify16
from local16 import sign_event
from topology import sign

EVIDENCE = Path(__file__).resolve().parent/"evidence"


@contextmanager
def trial(case):
    with tempfile.TemporaryDirectory() as name:
        root = Path(name)
        source = case.split("-")[0]
        shutil.copy(EVIDENCE/f"input-{source}", root)
        shutil.copytree(EVIDENCE/case, root/case)
        path = root/case/"trial.json"
        row = json.loads(path.read_bytes())
        yield root/case, row
        path.write_text(json.dumps(row), encoding="utf-8")
        with unittest.TestCase().assertRaises(ValueError):
            verify16.read(root, int(source), row["hold"], row["mode"])


def resign(note, record, **changes):
    """The public fixture signer can also sign a claim contradicted by the trace."""
    record.update(changes)
    del record["signature"]
    record.update(sign_event(sign(record["node"]), bytes.fromhex(note["base"]), **record))


class Replay(unittest.TestCase):
    def test_correct_positive_and_negative_controls(self):
        for case in ((2, "request", "same"), (1, "data", "missed"), (1, "answer", "keep"),
                     (2, "data", "ack"), (1, "ack", "data")):
            with self.subTest(case=case):
                verify16.read(EVIDENCE, *case)

    def test_mixed_trial(self):
        with trial("2-request-ack") as (_, row):
            row["notice"] = json.loads((EVIDENCE/"2-request-data"/"trial.json").read_bytes())["notice"]
        with trial("1-answer-data") as (root, _):
            shutil.copyfile(EVIDENCE/"1-answer-ack"/"renew.pcap", root/"renew.pcap")

    def test_observation(self):
        with trial("1-data-missed") as (_, row):
            note = row["notice"]
            note["observed"] = note["issued"]
        with trial("2-answer-keep") as (_, row):
            note = row["notice"]
            resign(note, note["decision"], decision="RELEASE")
        with trial("1-ack-ack") as (_, row):
            note = row["notice"]
            resign(note, note["decision"], rights=[True, 0])

    def test_local_time(self):
        with trial("1-ack-same") as (_, row):
            note = row["notice"]
            note["dispatch"] = note["seen"]+1
        with trial("2-request-data") as (_, row):
            note = row["notice"]
            resign(note, note["decision"], observed=note["ready"]["at"]-1)
        with trial("1-data-keep") as (_, row):
            note = row["notice"]
            resign(note, note["again"][2], at=6_700_000)

    def test_sender_exit_precedes_delayed_close_read(self):
        for case in ("2-request-data", "1-answer-keep", "2-data-data"):
            with self.subTest(case=case), trial(case) as (_, row):
                row["timing"]["finished"] = row["receiver"][-2][1]+1

    def test_candidate_and_repeated_input(self):
        with trial("1-ack-data") as (_, row):
            note = row["notice"]
            resign(note, note["ready"], candidate="00"*32)
        with trial("2-data-ack") as (_, row):
            note = row["notice"]
            resign(note, note["again"][2], input=note["ready"]["input"])
        with trial("2-data-same") as (root, _):
            path = root/"bulk.pcap"
            raw = bytearray(path.read_bytes())
            raw[-1] ^= 1
            path.write_bytes(raw)

    def test_final_state(self):
        with trial("2-answer-data") as (_, row):
            note = row["notice"]
            resign(note, note["states"][3][2], revision=1)
        with trial("1-data-data") as (_, row):
            note = row["notice"]
            resign(note, note["states"][5][2], revision=2)
        with trial("1-request-same") as (_, row):
            note = row["notice"]
            note["states"][0][2]["signature"] = "00"*64
        with trial("2-ack-ack") as (_, row):
            row["notice"]["states"].pop()


if __name__ == "__main__":
    unittest.main()
