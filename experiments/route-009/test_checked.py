"""Controls for the offline, public-only event observer. Never transmit a control."""
import unittest

from checked_kit import FrameChecks, bounded, document, identifier, instructions, steps, view
from link_kit import HERE8, join
from check_links import compare


class CheckedEvents(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        folder = HERE8/"evidence/single"
        roster = document(bounded(folder/"bootstrap.json", 65536))["roster"]
        cls.state = view(roster)
        rows, wires = join(folder, "single", False, set())
        cls.events = list(steps(rows[7]["events"], wires))

    def test_signature_and_port(self):
        reader = FrameChecks(self.state, 7)
        covered = set()
        for us, op, peer, raw, _ in self.events:
            if op < 2:
                continue
            kind = raw[20]
            if kind not in covered:
                altered = raw[:-1]+bytes([raw[-1] ^ 1])
                with self.assertRaisesRegex(ValueError, "AUTH_FAILED"):
                    reader.verify(us, op, peer, altered)
                covered.add(kind)
            if op == 2 or kind != 1:
                with self.assertRaisesRegex(ValueError, "Ethernet direction"):
                    reader.verify(us, op, {4: 13, 13: 4}[peer], raw)
            reader.verify(us, op, peer, raw)
        self.assertEqual(covered, set(range(1, 7)))

    def test_missing_local_evidence(self):
        for kind in (2, 3, 4):
            us, op, peer, raw, _ = next(e for e in self.events if e[3] and e[3][20] == kind)
            with self.assertRaisesRegex(ValueError, "missing or expired HELLO|no signed transcript"):
                FrameChecks(self.state, 7).verify(us, op, peer, raw)

    def test_task_binding(self):
        files = instructions()
        self.assertEqual(list(files), ["START.md", "links.md", "registry.json", "parameters.json",
                                       "wire-format.json", "registry-rules.md", "policy.md"])
        self.assertNotIn(b"checkpoint-example.json", files["registry-rules.md"])
        original = identifier(files, b"example")
        for name in files:
            self.assertNotEqual(original, identifier(files | {name: files[name]+b" "}, b"example"))
        changed = identifier(files, b"different")
        with self.assertRaisesRegex(ValueError, "exercise"):
            compare(original + bytes(201), changed + bytes(201))
