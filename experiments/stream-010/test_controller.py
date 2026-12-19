"""Driver boundary tests with in-memory BCP and scripted worker responses."""
from contextlib import ExitStack
from hashlib import sha256
from importlib import import_module
from io import BytesIO
import json
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import controller
from exchange import MemoryCircuit
from revision import EthernetControl, RevisionControl, checksum_for

driver = import_module("stream-004.run")


class DriverTests(unittest.TestCase):
    def test_explicit_profile_at_both_stages(self):
        args = ["2", "1", "data", "keep"]
        with patch.object(driver, "supervise") as supervise, patch.object(driver, "drive") as drive:
            driver.main(args + ["--ixo3"])
            supervise.assert_called_once_with(2, 40961, withdrawal=(2, 1, "data", "keep"), ixo3=True)
            driver.main(args + list(map(str, range(236))) + ["--ixo3"])
            drive.assert_called_once_with((2, 1, "data", "keep"), list(range(236)), None,
                                          native=controller)
            with self.assertRaises(ValueError):
                driver.main(args + ["one", "--ixo3"])
            for legacy in (args, args + ["both"]):
                driver.main(legacy)
                self.assertFalse(supervise.call_args.kwargs["ixo3"])

    def test_clock_selection(self):
        with ExitStack() as stack:
            lab = EthernetControl(1, MemoryCircuit(), stack)
            self.assertEqual(lab.report["schema"], "STREAM-010/control/1")
            with patch("time.monotonic_ns", return_value=lab.start+1234567), patch("time.sleep") as wait:
                self.assertEqual(lab.us(), (lab.start+1234567)//1000-lab.start//1000)
                lab.wait_round()
                wait.assert_called_once_with(1.02)

    def test_scheduled_commands(self):
        for source, hold, mode, size in ((1, "data", "keep", 40961),
                                         (2, "data", "ack", 20480),
                                         (1, "ack", "data", 30720)):
            with self.subTest(mode=mode), ExitStack() as stack:
                lab = RevisionControl(source, stack)
                args = source, 1, hold, mode
                ports = dict(zip(driver.assigned(source), range(10, 38), strict=True))
                log, stale, regranted = {}, [], []

                def write(worker, cmd):
                    if "Node" in cmd:
                        n = worker.node = cmd["Node"]
                        self.assertEqual(cmd["Profile"], "STREAM-010")
                        self.assertEqual(("Hash" in cmd, "Seed" in cmd, "Fault" in cmd),
                                         (n <= 2, n == source, False))
                        self.assertEqual(cmd["Pair"], [c.hex() for c in lab.contexts])
                        if n <= 2:
                            self.assertEqual(cmd["Hash"], checksum_for(40961).hex())
                        worker.updated = False
                        return
                    op = cmd["Op"]
                    if op == "start":
                        self.assertEqual(cmd["Until"], log["deadline"])
                    if op == "stale":
                        self.assertNotIn("decided_us", log)
                        stale.append(worker.node)
                    if op == "regrant":
                        self.assertEqual(cmd["Until"], log["new_deadline"])
                        self.assertGreater(cmd["Until"], log["deadline"])
                        regranted.append(worker.node)
                    status = controller.matrix.expected(cmd, mode, worker.updated)
                    worker.updated |= op in ("install", "update")
                    reply = dict(status=status, us=lab.us(), revision=1+worker.updated, bytes=0)
                    worker.stdout = BytesIO(json.dumps(reply).encode()+b"\n")

                # Exercise the scheduler without sockets, child processes or files.
                process = stack.enter_context(patch.object(driver, "subprocess"))
                process.Popen.side_effect = lambda *a, **k: SimpleNamespace(
                    stdout=BytesIO(b"READY\n"), wait=lambda timeout: 0)
                for name in ("cleanup", "os", "select"):
                    stack.enter_context(patch.object(driver, name))
                stack.enter_context(patch.object(driver, "write", write))
                clock = stack.enter_context(patch.object(driver, "time"))
                clock.monotonic_ns.side_effect = lambda: lab.start+lab.us()*1000
                path = stack.enter_context(patch.object(driver, "Path"))
                path.return_value.read_bytes.return_value = controller.prefix(size)
                driver.play(args, lab, ports, log, stack, native=controller)
                self.assertEqual(stale, driver.NODES)
                self.assertEqual(regranted, driver.NODES if mode == "keep" else [])
                self.assertEqual(log["new_deadline"] == 0, mode != "keep")
                self.assertEqual(len(lab.frames), 376 if mode == "keep" else 348)
                self.assertEqual(log["size"], size)
                self.assertEqual(sha256(controller.prefix(40961)).digest(), checksum_for(40961))
                self.assertTrue(all("Until" not in row[1] for row in log["calls"]))
                self.assertLessEqual(log["renewal_us"], log["decided_us"])
