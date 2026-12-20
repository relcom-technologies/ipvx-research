"""Verify the NET-001-L offline publication schedule and the two independent clocks."""
import json
from pathlib import Path
import unittest

from publication_budget import SECOND, bench, report, trial, workload


class PublicationBudget(unittest.TestCase):
    def test_exact_adapter_work_and_external_probe(self):
        baseline = [[name] for name in ("eth_chainId", "web3_clientVersion", "eth_syncing",
                                        "eth_getBlockByNumber", "eth_getBlockByHash",
                                        "eth_getBlockByNumber")]
        baseline.extend([["eth_getCode"]*3, ["registry", "registry", "transit"]])
        selected = [["edge"]*4, ["connection"]*2, ["node"]*3, ["ownerOf"]*3, ["allowsEdge"]*8]
        for full, expected, count in ((False, baseline, 12), (True, baseline+selected, 32)):
            with self.subTest(full=full):
                result = workload(full)
                self.assertEqual(result["probe"], ["eth_syncing"])
                self.assertEqual(result["batches"], expected)
                self.assertEqual(result["adapter_requests"], count)
                self.assertEqual(sum(map(len, result["batches"])), count)

    def test_probe_period_and_signed_sequences(self):
        with bench() as lab:
            for sequence, at, probe, batches in ((1, 0, 0, 14), (2, 5*SECOND-1, 0, 0),
                                                 (3, 5*SECOND, 5*SECOND, 1)):
                lab.tick = at
                lab.batches.clear()
                self.assertEqual(lab.sender.poll(clock_trusted=True), lab.head)
                self.assertEqual(len(lab.batches), batches)
                if batches == 1:
                    self.assertEqual(lab.batches, [["eth_syncing"]])
                self.assertEqual(lab.source._polled_ns, probe)
                self.assertEqual(lab.sender._sequence, sequence)
                for port in lab.ports.values():
                    self.assertEqual(lab.read(port), "ACCEPT")
                    self.assertEqual((port._sequence, port._tick), (sequence, probe))
                self.assertEqual(len(lab.batches), batches)

    def check_trial(self, publication, use, **schedule):
        result = trial(**schedule)
        self.assertTrue(result["adapter_saved"])
        self.assertEqual(result["publisher"], publication)
        self.assertEqual(result["snapshot"], use)
        self.assertEqual(result["pipes"], {"A": use, "R": use, "B": use})

    def test_successful_adapter_can_finish_too_late_for_publication(self):
        for elapsed in (5*SECOND, 6*SECOND-1, 6*SECOND):
            with self.subTest(elapsed=elapsed):
                self.check_trial("ACCEPT", "ACCEPT", rpc_ns=elapsed)
        self.check_trial("STATE_UNAVAILABLE", "STATE_UNAVAILABLE", rpc_ns=6*SECOND+1)

    def test_successful_publication_can_be_too_late_to_use(self):
        for phase in ("marker_ns", "use_ns"):
            with self.subTest(phase=phase):
                self.check_trial("ACCEPT", "ACCEPT", rpc_ns=5*SECOND, **{phase: SECOND})
                self.check_trial("ACCEPT", "STATE_UNAVAILABLE", rpc_ns=5*SECOND,
                                 **{phase: SECOND+1})

    def test_first_use_is_local_to_each_receiver(self):
        with bench(delay=5*SECOND) as lab:
            self.assertEqual(lab.sender.poll(clock_trusted=True), lab.head)
            lab.tick = 6*SECOND
            self.assertEqual(lab.read(lab.ports["A"]), "ACCEPT")
            lab.tick += 1
            for name in ("A", "R", "B"):
                self.assertEqual(lab.read(lab.ports[name]), "STATE_UNAVAILABLE")
            self.assertEqual(lab.ports["A"]._sequence, 1)
            for name in ("R", "B"):
                self.assertEqual(lab.ports[name]._sequence, 0)

    def test_header_expiry_while_publication_is_still_on_time(self):
        self.check_trial("ACCEPT", "ACCEPT", age=1795, use_ns=6*SECOND-1)
        self.check_trial("ACCEPT", "STATE_STALE", age=1795, use_ns=6*SECOND)

    def test_report(self):
        record = Path(__file__).with_name("publication_budget.json")
        self.assertEqual(json.loads(record.read_bytes()), report())


if __name__ == "__main__":
    unittest.main()
