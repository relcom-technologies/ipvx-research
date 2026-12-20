"""Synthetic STREAM-014 controller tests. No processes, C library or network."""
from contextlib import nullcontext
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

import run14
from test_audit_bulk import capture
from test_audit_time import trial


class ControllerTests(unittest.TestCase):
    def test_files_and_worker_fields(self):
        payloads = run14.public_files()
        self.assertNotEqual(payloads[1], payloads[2])
        for source, body in payloads.items():
            self.assertEqual(len(body), 43_520)
            digest = sha256(body).hexdigest()
            _, paths, ends, _, _ = capture(reverse=source == 2)
            for sending in (True, False):
                data = run14.setup(source, sending, digest, paths, ends)
                self.assertEqual(set(data), {"op", "source", "total", "sha256", "lanes"})
                self.assertEqual((data["op"], data["source"], data["total"], data["sha256"]),
                                 ("init", source, len(body), digest))
                for lane, path, end in zip(data["lanes"], paths, ends, strict=True):
                    self.assertEqual(lane, dict(peer=path["nodes"][1 if sending else -2],
                        until=4_000_000, ack=end["ack"].hex(), data=end["data"].hex(),
                        context=path["context"].hex(),
                        send=(path["forward"][0] if sending else path["reverse"][-1]).hex(),
                        read=(path["reverse"][0] if sending else path["forward"][-1]).hex()))

    def test_worker_configuration_and_readback(self):
        for source in (1, 2):
            payload = run14.public_files()[source]
            digest = sha256(payload).hexdigest()
            _, paths, ends, _, _ = capture(reverse=source == 2)
            observer = Mock()
            observer.lab.source = source

            def fake_worker(go, folder, language, sending, init, *, file_mode):
                self.assertTrue(file_mode)
                self.assertEqual(language, "go" if source == 1 else "python")
                self.assertEqual(init, run14.setup(source, sending, digest, paths, ends))
                self.assertEqual(folder.stat().st_mode & 0o077, 0)
                if sending:
                    self.assertEqual((folder/"input").stat().st_mode & 0o077, 0)
                    self.assertEqual((folder/"input").read_bytes(), payload)
                else:
                    self.assertEqual(list(folder.iterdir()), [])
                    run14.write_new(folder/"received", payload)
                return nullcontext(Mock())

            with self.subTest(source=source), TemporaryDirectory() as work, \
                    patch.object(run14, "worker", side_effect=fake_worker) as workers, \
                    patch.object(run14, "Transit", return_value=nullcontext(Mock())) as transit:
                root = Path(work)
                run14.transfer(("peer", "relay"), root, root, observer, payload, digest, paths, ends)
                self.assertEqual(workers.call_count, 2)
                self.assertEqual(transit.call_args.args, ("relay", len(payload), paths))
                observer.exchange.assert_called_once()

    def test_both_interruption_points(self):
        for fault in ("prefix7", "final"):
            with self.subTest(fault=fault):
                self.exchange(fault)

    def exchange(self, fault):
        row, groups = trial(fault)
        pair, lab, tap = Mock(), Mock(fault=fault, offline=False), Mock(edges=0)
        lab.cut.side_effect = lambda: setattr(lab, "offline", True)
        lab.extend.return_value = 6_700_000
        pair.rx.read.side_effect = [reply for _, _, reply in row["receiver"]]
        pair.rx.process.wait.return_value = pair.rx.process.returncode = 0
        pair.rx.process.stdout.read.return_value = b""
        observer = run14.Controller(lab)
        observer.now = Mock(return_value=100)
        sender = iter(row["timing"]["events"])
        expected = iter(groups)

        def event(pair):
            item = next(sender, None)
            if item is None:
                return dict(done=True)
            if item["op"] == "granted":
                observer.now.return_value = 2_500_000
                observer.renew(pair)
            if item["op"] == "batch":
                first = item["first"]
                item["frames"] = [str(n) for n in range(first, min(first+10_240, 43_520), 1280)]
            observer.now.return_value = item["seen"]
            return item

        def route(pair, lane, side, at, frame):
            group = next(expected)
            self.assertEqual((lane, side+1), tuple(group[:2]))
            self.assertEqual(lane, int(lab.offline))
            if not side:
                self.assertEqual(frame, str(group[3]))
            tap.edges += 7
            return frame

        tap.route.side_effect = route
        observer.event = event
        observer.exchange(pair, tap, row["sha256"])
        self.assertIsNone(next(expected, None))
        self.assertEqual(observer.lost, "29440" if fault == "prefix7" else "cd"*170)
        self.assertEqual(observer.compared, 8960 if fault == "prefix7" else 2560)
        self.assertEqual([x[2] for x in observer.receiver], [x[2] for x in row["receiver"]])
        lab.cut.assert_called_once_with()
        signals = [call.kwargs["op"] for call in pair.tx.write.call_args_list]
        self.assertEqual(signals, ["start"]+["ack"]*4+(["grant"] if fault == "final" else [])+["ack"])
        if fault == "final":
            pair.transit.renew.assert_called_once_with(1, 2_500_000, 6_700_000)
        else:
            lab.extend.assert_not_called()
            pair.transit.renew.assert_not_called()

    def test_rechecks_precede_release_and_grants(self):
        lab, pair = Mock(fault="final", offline=False), Mock()
        observer = run14.Controller(lab)
        lab.start_clock.side_effect = ValueError("unavailable")
        with self.assertRaisesRegex(ValueError, "unavailable"):
            observer.start(pair)
        observer.now = Mock(return_value=2_500_000)
        with self.assertRaisesRegex(ValueError, "unexpected refresh"):
            observer.renew(pair)
        lab.cut.side_effect = lambda: setattr(lab, "offline", True)
        observer.disconnect("aa")
        with self.assertRaisesRegex(ValueError, "repeated interruption"):
            observer.disconnect("bb")
        lab.up_link.return_value = False
        with self.assertRaisesRegex(ValueError, "disconnected link"):
            observer.hop(1, 3, b"frame")
        lab.extend.side_effect = ValueError("withdrawn")
        with self.assertRaisesRegex(ValueError, "withdrawn"):
            observer.renew(pair)
        pair.rx.write.assert_not_called()
        pair.tx.write.assert_not_called()
        pair.transit.renew.assert_not_called()

    def test_stop_preserves_partial_record_and_never_retries(self):
        lab = Mock(fault="prefix7", report={"frames": []}, capture=b"partial")
        lab.admit.side_effect = ValueError("test rejection")
        with TemporaryDirectory() as work, patch.object(run14, "Sites", return_value=lab), \
                patch.object(run14, "transfer") as transfer, patch("builtins.print"):
            root = Path(work)/"series"
            unused = Path(__file__).resolve()
            with self.assertRaisesRegex(ValueError, "test rejection"):
                run14.series(unused, unused, root)
            lab.admit.assert_called_once_with((root/"input-2").read_bytes())
            transfer.assert_not_called()
            self.assertEqual({p.name for p in root.iterdir()}, {"input-1", "input-2", "2-prefix7"})
            case = root/"2-prefix7"
            self.assertEqual((case/"control.pcap").read_bytes(), b"partial")
            self.assertEqual(json.loads((case/"control.json").read_bytes()), lab.report)
            stopped = json.loads((case/"stopped.json").read_bytes())
            self.assertEqual((stopped["stage"], stopped["error"]), ("opening", "ValueError"))
            with self.assertRaises(FileExistsError):
                run14.series(unused, unused, root)
