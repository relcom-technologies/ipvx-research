"""Pass IXO3 through real BCP cores over the memory circuit. No interfaces."""
from contextlib import ExitStack
from dataclasses import replace
import unittest
from unittest.mock import patch

from open21 import Opening, opening
from exchange import MemoryCircuit, OfflineControl
from profile5 import view
from topology import PEERS, encrypt, path, sign
from worker import Speaker, public_keys
from bcp import build


class Endpoint(Opening, Speaker):
    def __init__(self, lab, n):
        self.lab, self.n, self.source = lab, n, lab.source
        self.total, self.checksum = 706561, bytes(range(32))
        self.sign, self.core = sign(n), lab.cores[n]
        self.point, self.me = lab.snap.checkpoint, lab.snap.nodes[n]
        self.sessions = {b: sid for (a, b), sid in lab.session.items() if a == n}
        self.opened, self.manifests = {}, {}
        self.paths = [path(i, 0, self.source) for i in (3, 23)]
        self.log, self.starts = {"events": []}, []

    def us(self):
        return self.lab.us()

    def next_sequence(self, peer):
        return self.lab.seq(self.n, peer)

    def tx(self, peer, frame):
        self.lab.pending.append((self.n, peer, frame))

    def launch(self):
        self.starts.append((len(self.opened), len(self.manifests), len(self.lab.pending)))


class Exchange(unittest.TestCase):
    def prepare(self, source=1):
        stack = ExitStack()
        self.addCleanup(stack.close)
        lab = self.lab = OfflineControl(source, MemoryCircuit(), stack)
        roster = [public_keys(sign(n), encrypt(n)) for n in PEERS]
        for core in lab.cores.values():
            core.state = view(roster)
        lab.discover()
        lab.circuit.now = 5_100_000
        lab.pending = []
        self.sender = Endpoint(lab, source)
        self.receiver = Endpoint(lab, 3-source)

    def traverse(self):
        lab = self.lab
        self.assertEqual(len(lab.pending), 1)
        start, peer, frame = lab.pending.pop()
        nodes = frame.fields["path"]
        self.assertEqual(nodes[:2], (start, peer))
        for i, (a, b) in enumerate(zip(nodes, nodes[1:])):
            final = i == 6
            result = lab.transmit(a, b, frame, "DELIVER" if final else "FORWARD")
            if not final:
                self.assertIsNone(result.plaintext)
                nxt = nodes[i+2]
                frame = build.rewrap(result.frame, lab.session[b, nxt], lab.seq(b, nxt), i+1, sign(b))
        return result

    def test_both_directions(self):
        for source in (1, 2):
            with self.subTest(source=source):
                self.prepare(source)
                tx, rx = self.sender, self.receiver
                tx.begin()
                for lane in (0, 1):
                    request = self.traverse()
                    self.assertEqual(request.frame.fields["path"], tx.paths[lane])
                    self.assertEqual(len(request.plaintext), 128)
                    rx.deliver(request)
                    self.assertEqual(len(rx.starts), lane)
                    self.assertFalse(tx.starts)
                    receipt = self.traverse()
                    self.assertEqual(receipt.frame.fields["path"], tx.paths[lane][::-1])
                    self.assertEqual(receipt.frame.fields["issued"], request.frame.fields["issued"])
                    self.assertEqual(len(receipt.plaintext), (138, 170)[lane])
                    tx.deliver(receipt)
                    self.assertEqual(tx.opened, rx.opened)
                    self.assertEqual(tx.opened[lane], request.frame.fields["immutable_hash"])
                    self.assertEqual(tx.manifests, rx.manifests)
                    self.assertEqual(tx.manifests[lane], opening.parse(request.plaintext, lane))
                self.assertEqual(tx.starts, [(2, 2, 0)])
                self.assertEqual(rx.starts, [(2, 2, 1)])
                self.assertEqual(len(self.lab.frames), 320)
                for party, kind in ((tx, 5), (rx, 6)):
                    self.assertEqual([e[1:] for e in party.log["events"]],
                                     [["choose", i, kind] for i in (0, 1)])
                with self.assertRaises(ValueError):
                    tx.deliver(receipt)
                with self.assertRaises(ValueError):
                    tx.begin()

    def test_roles_and_paths(self):
        self.prepare()
        with self.assertRaises(ValueError):
            self.receiver.begin()
        self.sender.paths.reverse()
        with self.assertRaises(ValueError):
            self.sender.begin()
        self.assertFalse(self.lab.pending)

    def test_incomplete_discovery(self):
        self.prepare()
        self.sender.core._routes.popitem()
        with self.assertRaisesRegex(ValueError, "discovery"):
            self.sender.begin()
        self.assertFalse(self.lab.pending)

    def test_bulk_policy_is_required(self):
        self.prepare()
        state = self.sender.core.state
        authorize = type(state).authorize_path

        def restrict(view, *args, **kwargs):
            if kwargs.get("size") == 1308:
                raise ValueError("DATA denied")
            return authorize(view, *args, **kwargs)

        with patch.object(type(state), "authorize_path", restrict):
            with self.assertRaisesRegex(ValueError, "DATA denied"):
                self.sender.begin()
        self.assertFalse(self.lab.pending)

    def test_no_receipt_for_wrong_object(self):
        self.prepare()
        self.sender.begin()
        self.receiver.checksum = bytes(32)
        with self.assertRaisesRegex(ValueError, "object binding"):
            self.receiver.deliver(self.traverse())
        self.assertFalse(self.lab.pending or self.receiver.starts)

    def test_second_receipt_commits_both_contexts(self):
        self.prepare()
        tx, rx = self.sender, self.receiver
        tx.begin()
        rx.deliver(self.traverse())
        tx.deliver(self.traverse())
        rx.deliver(self.traverse())
        receipt = self.traverse()
        bad = replace(receipt, plaintext=receipt.plaintext[:-1]+bytes([receipt.plaintext[-1]^1]))
        with self.assertRaisesRegex(ValueError, "receipt mismatch"):
            tx.deliver(bad)
        self.assertEqual(list(tx.opened), [0])
        self.assertFalse(tx.starts)


if __name__ == "__main__":
    unittest.main()
