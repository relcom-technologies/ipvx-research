"""End-to-end content and session controls over the framed lab paths."""
from contextlib import contextmanager
import os
import tempfile

from support import PortTest
from exercise import worker
from fixture import BATCH, CHUNK, FILES, TOTAL, config, fixtures, payload
from check_frames import Trace


class Content(PortTest):
    @contextmanager
    def other_sender(self, source, label):
        # Only this control gives a second source the same public fixture
        # material. Its file has the same length and a different digest.
        paths, keys = fixtures(source, label)
        setup = config(source, True, paths, keys)
        other = "go" if source == "python" else "python"
        setup["seed"], setup["sha256"] = FILES[other]
        with tempfile.TemporaryDirectory() as work:
            with worker(self.tools[0], work, source, True, setup) as second:
                yield second, other

    def test_wrong_expected_digest_stops_before_final_ack(self):
        for source in FILES:
            with self.subTest(source=source), self.pair(source, wrong_digest=True) as pair:
                self.advance(pair, 4)
                frames = pair.send(0, 5000)
                self.stop(pair.rx, op="data", lane=0, now=5001, frames=frames)

    def test_previous_ack_at_identical_position(self):
        for source in FILES:
            with self.subTest(source=source):
                with self.pair(source) as previous:
                    first = previous.send(0, 1000)
                    answer = previous.deliver(0, 1000, first)
                    ack = previous.route(0, 1, 1001, answer["ack"])
                    # Establish that the exact reverse frame was valid.
                    self.assertEqual(previous.tx.request(op="ack", lane=0, now=1001, frame=ack),
                                     {"end": BATCH, "digest": ""})
                with self.pair(source) as current:
                    current.send(0, 1000)
                    self.assertNotEqual(previous.paths[0]["context"], current.paths[0]["context"])
                    self.stop(current.tx, op="ack", lane=0, now=1001, frame=ack)

    def test_conflicting_prefix_on_authorized_alternate(self):
        for source in FILES:
            label = os.urandom(16)
            with self.subTest(source=source), self.pair(source, label) as pair, \
                    self.other_sender(source, label) as (second, other):
                first = pair.send(0, 1000)
                self.assertEqual(pair.deliver(0, 1000, first[:-1]),
                                 dict(p=7*CHUNK, f=7*CHUNK, matches=0, ack=""))
                self.assertEqual(second.request(op="send", now=1000)["lane"], 0)
                at = 1_001_000
                self.assertEqual(second.request(op="timeout", now=at), {"lane": 1})
                retry = second.request(op="send", now=at)
                self.assertEqual(retry["lane"], 1)
                frames = [pair.route(1, 0, at, frame) for frame in retry["frames"]]
                self.assertNotEqual(payload(source)[:CHUNK], payload(other)[:CHUNK])
                # Verify both batches independently before testing the receiver.
                trace = Trace(pair.capture, source, label)
                for lane, name, now in [(0, source, 1000), (1, other, at)]:
                    data = payload(name)
                    for pos in range(0, BATCH, CHUNK):
                        trace.group(lane, 0, now, 0, pos, data[pos:pos+CHUNK])
                self.assertFalse(trace.raw.read(1))
                self.stop(pair.rx, op="data", lane=1, now=at+1, frames=frames)

    def test_one_wrong_final_byte_and_wrong_digest_ack(self):
        # Both senders have the same batch schedule. Route only one sender's
        # frames through the C relays at a time and share the first four ACKs.
        for source in FILES:
            for foreign_file in (False, True):
                label = os.urandom(16)
                with self.subTest(source=source, foreign_file=foreign_file), \
                        self.pair(source, label, wrong_digest=foreign_file) as pair, \
                        self.other_sender(source, label) as (second, other):
                    self.assertNotEqual(payload(source)[-1], payload(other)[-1])
                    for i in range(5):
                        at = 1000 * (i+1)
                        original = pair.tx.request(op="send", now=at)
                        foreign = second.request(op="send", now=at)
                        selected = foreign if foreign_file or i == 4 else original
                        frames = [pair.route(0, 0, at, frame) for frame in selected["frames"]]
                        if i == 4 and not foreign_file:
                            # Only the last byte differs from the intended file.
                            self.assertEqual(len(frames), 1)
                            trace = Trace(pair.capture, source, label)
                            intended = payload(source)
                            for j in range(4):
                                first, tick = j*BATCH, 1000*(j+1)
                                for pos in range(first, first+BATCH, CHUNK):
                                    trace.group(0, 0, tick, first, pos, intended[pos:pos+CHUNK])
                                trace.group(0, 1, tick+1, first, first+BATCH, b"")
                            trace.group(0, 0, at, TOTAL-1, TOTAL-1, payload(other)[-1:])
                            self.assertFalse(trace.raw.read(1))
                            self.stop(pair.rx, op="data", lane=0, now=at+1, frames=frames)
                            break
                        answer = pair.deliver(0, at, frames)
                        ack = pair.route(0, 1, at+1, answer["ack"])
                        command = dict(op="ack", lane=0, now=at+1, frame=ack)
                        if i == 4:
                            # Authentic ACK with correct position and sequence,
                            # but its digest belongs to the other object.
                            self.assertEqual(second.request(**command),
                                             dict(end=TOTAL, digest=FILES[other][1]))
                            self.stop(pair.tx, **command)
                            break
                        for sender in (pair.tx, second):
                            self.assertEqual(sender.request(**command),
                                             dict(end=(i+1)*BATCH, digest=""))
