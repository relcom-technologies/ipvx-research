"""Play the base cases in separate node and capture processes, inside the whole run order.

The links are local datagram sockets and every child shares the simulated clock,
see process_fixture.py. No namespace, packet socket or privilege drop is used.
"""
import json
import os
from pathlib import Path
import signal
import tempfile
import time
import unittest
from unittest.mock import patch

from base_cases import BASE, COUNTS, review_case
from bcp.wire import Reject
from integration.bcp02.tests.cycle_fixture import encryption, signing
from process_fixture import LocalCases
from publication_budget import SECOND, bench
from runners.bcp02.common import private_json
from state_pipe import SIZE
from state_spool import SpoolPort, TapPort
import test_coordinator as whole


def tapped(case, root):
    """Make bench() build three TapPorts. Return {role: read-only spool descriptor}."""
    spools, order = {}, iter("ARB")

    def port(*args, **options):
        role = next(order)
        path = root / (role + ".spool")
        out = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_APPEND, 0o600)
        spools[role] = os.open(path, os.O_RDONLY)
        case.addCleanup(os.close, out)
        case.addCleanup(os.close, spools[role])
        return TapPort(*args, spool=out, **options)

    case.enterContext(patch("publication_budget.PipePort", port))
    return spools


def model_options(folder, selection, binding, public, not_after):
    """The public state description for the children and one private key file per node."""
    keys = {}
    for slot, (role, nft) in enumerate(zip("ARB", selection.nfts, strict=True), 1):
        keys[role] = folder / (role + "-key.json")
        private_json(keys[role], dict(nft=nft, signing=signing(slot).private_bytes_raw().hex(),
                                      encryption=encryption(slot).private_bytes_raw().hex()))
    state = dict(nfts=selection.nfts, profile=binding.profile.hex(), fingerprint=binding.fingerprint.hex(),
                 public=public.hex(), not_after=not_after, addresses=[address.hex() for address in binding.addresses],
                 **{k: [rule.hex() for rule in getattr(selection, k)] for k in ("edges", "connections")})
    return dict(state=state, keys=keys)


class ProcessModel(whole.Model):
    """The same operator with real child processes for the base cases."""

    wrap = staticmethod(lambda cases: None)
    free = False

    def sleep(self, seconds):
        """With free=True, wait for real while a case plays. The children do not wait for this process."""
        if not (self.free and self.playing):
            return super().sleep(seconds)
        begin = last = time.monotonic_ns()
        while last - begin < seconds * SECOND:
            time.sleep(0.002)
            now = time.monotonic_ns()
            self.lab.tick += now - last
            last = now
            self.cases.tick()

    def publish(self, run):
        self.folder = self.case.root.parent / (self.case.root.name + "-stand")
        self.folder.mkdir(0o700)
        self.case.addCleanup(whole_tree, self.folder)
        self.spools = tapped(self.case, self.folder)
        return super().publish(run)

    def open_cases(self, run, *, run_id, **clocks):
        options = model_options(self.folder, run.selection, run.binding, self.lab.sender.public, run.not_after)
        self.started = []
        cases = LocalCases(self.folder, run_id=run_id, free=self.free, spools=self.spools, **options,
                           publications={role: port.publication for role, port in self.lab.ports.items()},
                           audit=lambda child: self.started.append((child["name"], child["process"].pid)), **clocks)
        self.case.addCleanup(cases.close)
        self.wrap(cases)
        return cases


def whole_tree(folder):
    for path in sorted(folder.rglob("*"), reverse=True):
        path.rmdir() if path.is_dir() else path.unlink()
    folder.rmdir()


class SeparateProcesses(whole.CoordinatorRun):
    # Only the shared capture and helpers of the parent class are wanted here.
    locals().update({name: None for name in dir(whole.CoordinatorRun) if name.startswith("test_")})

    def stopped(self, error, **expected):
        with patch.object(whole, "Model", ProcessModel):
            return super().stopped(error, **expected)

    def before_n07b(self, change=None, **expected):
        """Stop in the named case, or at the N07b signature when every case passed."""
        with patch.object(ProcessModel, "wrap", staticmethod(change or (lambda cases: None))):
            return self.stopped(sends=21, reports=1, **expected)

    def record(self, case):
        return json.loads(self.file("case-" + case))

    def test_ten_cases_in_separate_processes(self):
        end = self.before_n07b(error=whole.Fault, step="N07b signature",
                               setup=lambda stand: stand.fail.update(sign=22))
        self.assertEqual({row["case"]: (row["originals"], row["deliveries"], row["worker_rows"])
                          for row in end["cases"]}, COUNTS)
        for case in BASE:
            review_case(self.file("case-" + case))
        # Two captures for the whole run, three nodes per case and one more B in N09. Never this process.
        names = [name for name, _ in self.stand.started]
        self.assertEqual(sorted(names), sorted(["L1", "L2"] + list("ARB")*10 + ["B"]))
        self.assertEqual(len({pid for _, pid in self.stand.started} | {os.getpid()}), len(names) + 1)
        ready = [e for e in self.record("N09")["events"] if (e["node"], e["decision"]) == ("B", "READY")]
        self.assertEqual(len(ready), 2)
        self.assertGreater(ready[1]["monotonic"], ready[0]["monotonic"])
        # The files cover each capture without a gap.
        for link in ("L1", "L2"):
            total = sum(16 + len(bytes.fromhex(raw)) for case in BASE
                        for _, raw in self.record(case)["captures"][link]["frames"])
            pcap = self.stand.folder / "captures" / link / "capture.pcap"
            self.assertEqual(pcap.stat().st_size, 24 + total)

    def test_children_running_freely_in_real_time(self):
        with patch.object(ProcessModel, "free", True), patch("coordinator.BASE", ("P02", "N09")):
            end = self.before_n07b(error=whole.Fault, step="N07b signature",
                                   setup=lambda stand: stand.fail.update(sign=22))
        self.assertEqual([(row["case"], row["deliveries"], row["worker_rows"]) for row in end["cases"]],
                         [("P02", 1, 1), ("N09", 1, 1)])

    def test_frame_lost_by_the_capture_blocks_n07b(self):
        def lose(cases):
            deliver, lost = cases._deliver, []

            def once(capture, port, raw):
                if capture and port == "b0" and len(raw) > 700 and not lost:
                    lost.append(raw)
                else:
                    deliver(capture, port, raw)
            cases._deliver = once
        self.before_n07b(lose, error=ValueError, step="P01", message="without capture")
        with self.assertRaisesRegex(ValueError, "without capture"):
            review_case(self.file("case-P01"))

    def test_kernel_drop_count_blocks_n07b(self):
        def count(cases):
            receive = cases.receive

            def dropped(child, event):
                receive(child, dict(event, drops=1) if event["decision"] == "MARK" else event)
            cases.receive = dropped
        self.before_n07b(count, error=ValueError, step="P01", message="capture coverage")

    def test_foreign_ethertype_blocks_n07b(self):
        foreign = bytes(12) + b"\x08\x00" + bytes(46)
        self.before_n07b(lambda cases: cases.inject.append(("a0", foreign)), error=ValueError, step="P01",
                         message="FAIL_ISOLATION")
        self.assertIn(foreign.hex(), [raw for _, raw in self.record("P01")["captures"]["L1"]["frames"]])

    def test_dead_node_blocks_n07b(self):
        def kill(cases):
            step = cases.step

            def killing():
                if any(e["decision"] == "TX" for e in cases.events) and "R" in cases.children:
                    process = cases.children["R"]["process"]
                    process.send_signal(signal.SIGKILL)
                    process.wait(5)
                step()
            cases.step = killing
        self.before_n07b(kill, error=ValueError, step="P01", message="R exited")
        self.assertEqual(set(self.stand.cases.children), {"L1", "L2"})


class Spool(unittest.TestCase):
    def setUp(self):

        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.spools = tapped(self, root)
        self.path = root / "B.spool"
        self.lab = self.enterContext(bench())

    def publish(self, times=1, seconds=5):
        for _ in range(times):
            self.lab.tick += seconds * SECOND
            self.lab.sender.poll(clock_trusted=True)
            for port in self.lab.ports.values():
                self.assertEqual(self.lab.read(port), "ACCEPT")

    def late(self):
        port = self.lab.ports["B"]
        result = SpoolPort(self.spools["B"], self.lab.sender.public, port.binding, self.lab.scope,
                           publication=port.publication, not_after=None, pause=lambda seconds: None,
                           wall=self.lab.wall, monotonic=self.lab.monotonic)
        self.addCleanup(os.close, result.fd)
        return result

    def test_a_process_started_late_reads_the_current_state(self):
        self.publish(12)  # more than the eight records a pipe reader may fall behind
        port = self.late()
        self.assertEqual(self.lab.read(port), "ACCEPT")
        self.assertEqual(port.publication_number, 12)
        self.publish()
        self.assertEqual((self.lab.read(port), port.publication_number), ("ACCEPT", 13))
        self.assertEqual(self.lab.read(self.late()), "ACCEPT")

    def test_an_expired_lease_is_not_state(self):
        self.publish(2)
        first = self.late()
        self.assertEqual(self.lab.read(first), "ACCEPT")
        self.lab.tick += 7 * SECOND
        self.assertEqual(self.lab.read(self.late()), "STATE_UNAVAILABLE")
        self.assertEqual(self.lab.read(first), "STATE_UNAVAILABLE")

    def test_changed_or_missing_records_are_refused(self):
        self.publish(4)
        raw = self.path.read_bytes()
        self.assertEqual(len(raw), 4*SIZE)
        flipped = bytearray(raw)
        flipped[SIZE + 200] ^= 1
        for changed in (bytes(flipped), raw[SIZE:], raw[:SIZE] + raw[2*SIZE:], raw[SIZE:2*SIZE] + raw[SIZE:],
                        raw[:3*SIZE], raw[:-1]):
            with self.subTest(size=len(changed)):
                self.path.write_bytes(changed)
                self.assertNotEqual(self.lab.read(self.late()), "ACCEPT")
        self.path.write_bytes(raw)
        self.assertEqual(self.lab.read(self.late()), "ACCEPT")

    def test_a_failed_publication_stays_final(self):
        self.publish(2)
        self.lab.tick += 5 * SECOND
        with patch.object(self.lab.source, "_read", side_effect=Reject("STATE_CONFLICT")), \
                self.assertRaises(Reject):
            self.lab.sender.poll(clock_trusted=True)
        self.assertNotEqual(self.lab.read(self.lab.ports["B"]), "ACCEPT")
        self.assertEqual(len(self.path.read_bytes()), 3*SIZE)
        port = self.late()
        self.assertEqual(self.lab.read(port), "STATE_CONFLICT")
        self.assertNotEqual(self.lab.read(port), "ACCEPT")


if __name__ == "__main__":
    unittest.main()
