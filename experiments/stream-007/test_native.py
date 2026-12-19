"""Check IXO3 control with real elapsed time and in-memory Ethernet frames."""
from contextlib import ExitStack
from hashlib import sha256
import json
import unittest

from native import NativeControl
from exchange import MemoryCircuit
from mesh import elapsed
from topology import path
import opening


class NativeOpening(unittest.TestCase):
    def test_authenticated_lanes_and_renewals(self):
        choices = []

        class Inspect(NativeControl):
            def _choose(self, a, at, traffic, size, **kwargs):
                route = super()._choose(a, at, traffic, size, **kwargs)
                choices.append((route.nodes, traffic, size))
                return route

        with ExitStack() as stack:
            lab = Inspect(2, MemoryCircuit(), stack)
            data = b"\x00opaque\xff"
            digest = sha256(data).digest()
            lanes, total, checksum = lab.prepare(len(data), digest)
            self.assertEqual((total, checksum), (len(data), digest))
            self.assertEqual((len(lab.frames), len(lab.packets)), (320, 28))
            self.assertEqual(lab.report["schema"], "STREAM-007/control/1")
            expected = []
            for i, lane in enumerate(lanes):
                nodes = path((3, 23)[i], 0, 2)
                expected += [(nodes, 0, 144), (nodes[::-1], 1, (154, 186)[i])]
                frames = lab.packets[14*i:14*i+14]
                fields = frames[0].fields
                raw, = lab.cores[2].journal.db.execute(
                    "SELECT plaintext FROM requests WHERE message=?", (fields["message"],)).fetchone()
                manifest = opening.parse(raw, i)
                self.assertEqual((manifest.total, manifest.digest), (total, checksum))
                self.assertEqual(lane, dict(nodes=nodes, context=fields["immutable_hash"],
                                            data=manifest.data, ack=manifest.ack,
                                            sessions=[f.fields["session"] for f in frames[:7]]))
                entry = lab.report["opens"][i]
                self.assertEqual((entry["index"], entry["context"]), (i, lane["context"].hex()))
                self.assertLess(entry["picked_us"], entry["return_us"])
                issued = elapsed(entry["picked_us"])["now"]
                self.assertTrue(all(f.fields["issued"] == issued for f in frames))
                self.assertNotIn(manifest.data.hex(), json.dumps(lab.report))
                self.assertNotIn(manifest.ack.hex(), json.dumps(lab.report))
                lab.renew(i)
            self.assertEqual(choices, expected * 2)
            self.assertEqual(len(lab.frames), 348)
            with self.assertRaises(ValueError):
                lab.prepare(total, checksum)

    def test_altered_completion_releases_no_grant(self):
        class Damaged(NativeControl):
            def deliver(self, route, kind, message, request, plain):
                got, context, sessions = super().deliver(route, kind, message, request, plain)
                # Change the application input only after BCP has authenticated it.
                if kind == 6 and got[96] == 2:
                    got = got[:-1] + bytes([got[-1] ^ 1])
                return got, context, sessions

        with ExitStack() as stack:
            lab = Damaged(1, MemoryCircuit(), stack)
            with self.assertRaisesRegex(ValueError, "mismatched IXO3 receipt"):
                lab.prepare(1, sha256(b"x").digest())
            self.assertEqual(len(lab.frames), 320)
            self.assertEqual(lab.report["opens"], [])
            with self.assertRaises(ValueError):
                lab.renew(0)
