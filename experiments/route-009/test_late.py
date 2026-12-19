"""Receipt checks for the delay profile. All test records are generated here."""
from copy import deepcopy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from late_queue import Case, PAIR, SCHEMA, mesh, port, schedule
from late_review import digest, reference, review, series


class DelayedDelivery(unittest.TestCase):
    @staticmethod
    def generated(case):
        samples, roster = [], []
        identities = mesh.queue.identities

        def generate():
            keys, public = identities()
            roster.extend(public)
            return keys, public

        with schedule(case), patch.object(mesh.queue, "identities", generate):
            _, rows, wires = mesh.queue.simulate(case.mode, router=port.observed(PAIR, samples))
        return dict(schema=SCHEMA, schedule=case.label, mode=case.mode, nodes=PAIR,
                    roster=roster, controls=samples, events=[row["events"] for row in rows.values()],
                    frames=[raw.hex() for raw in wires.values()])

    @classmethod
    def setUpClass(cls):
        cls.case = Case("cross", "confirm", "forwarding")
        cls.data = cls.generated(cls.case)
        cls.control = reference(cls.case)

    def test_arrival_and_decision(self):
        result = review(self.case, self.data, self.control)
        self.assertEqual(result["samples"], len(self.data["controls"]))
        with self.assertRaisesRegex(ValueError, "wrong case"):
            review(Case("cross", "confirm", "installed"), self.data, self.control)
        for error in ("earlier", "duplicate", "omitted", "missing sample"):
            data = deepcopy(self.data)
            events = data["events"][12]
            rx, = [e for e in events if e[:2] == [self.case.arrival, "rx"]]
            message = "delivery time or multiplicity"
            if error == "earlier":
                rx[0] -= 1
            elif error == "duplicate":
                events.append(rx.copy())
            elif error == "omitted":
                events[events.index(rx)+1][1] = "loss"
                message = "late disposition"
            else:
                data["controls"] = [s for s in data["controls"] if s[1] != self.case.arrival]
                message = "participant observations"
            with self.subTest(error=error), self.assertRaisesRegex(ValueError, message):
                review(self.case, data, self.control)

    def change_signature(self, case, original):
        data = deepcopy(original)
        key, = [e[3] for e in data["events"][case.receiver-1] if e[1] == "superseded"]
        for i, text in enumerate(data["frames"]):
            raw = bytes.fromhex(text)
            if digest(raw).hex() == key:
                changed = raw[:-1]+bytes([raw[-1] ^ 1])
                data["frames"][i] = changed.hex()
                break
        else:
            self.fail("missing original frame")
        for history in data["events"]:
            for event in history:
                if len(event) >= 4 and event[3] == key:
                    event[3] = digest(changed).hex()
        return data

    def test_late_frame_requires_valid_signature(self):
        from bcp.wire import Reject
        # The reader visits node 7 first. In cross this checks its own
        # outgoing CONFIRM. In passive it checks the actual late input.
        data = self.change_signature(self.case, self.data)
        with self.assertRaisesRegex(ValueError, "unexpected receive rejection") as err:
            review(self.case, data, self.control)
        self.assertIsInstance(err.exception.__context__, Reject)
        self.assertEqual(err.exception.__context__.code, "AUTH_FAILED")
        case = Case("passive", "confirm", "forwarding")
        control = reference(case)
        original = self.generated(case)
        review(case, original, control)
        with self.assertRaises(Reject) as invalid:
            review(case, self.change_signature(case, original), control)
        self.assertEqual(invalid.exception.code, "AUTH_FAILED")

    def test_package_separation(self):
        from io import BytesIO
        from zipfile import ZipFile
        from late_kit import build, shared
        from port_kit import build as original

        task, reviewer = build()
        self.assertEqual((task, reviewer), build())
        for old, new, extra in zip(original(clarified=True), (task, reviewer), (
                {"DELAY.md"},
                {"DELAY-REVIEW.md", "experiments/route-009/late_queue.py",
                 "experiments/route-009/late_review.py", "experiments/route-009/late-results.json"}
        ), strict=True):
            with ZipFile(BytesIO(old)) as source, ZipFile(BytesIO(new)) as extended:
                self.assertEqual(set(source.namelist()) | extra, set(extended.namelist()))
                files = {path: extended.read(path) for path in extended.namelist()}
                self.assertEqual(files.pop("SHA256SUMS.txt"), shared.manifest(files))
                for path in source.namelist():
                    if path != "SHA256SUMS.txt":
                        self.assertEqual(files[path], source.read(path))

    def test_missing_placement(self):
        with tempfile.TemporaryDirectory() as work:
            folder = Path(work)
            (folder/"javascript-7").mkdir()
            with self.assertRaisesRegex(ValueError, "placements"):
                series(folder)
