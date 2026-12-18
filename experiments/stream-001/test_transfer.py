from hashlib import sha256
from pathlib import Path
import socket
import tempfile
import time
import unittest
from unittest.mock import patch

from adapters.bcp02.rpc import PinnedHTTPS
from bcp import build
from bcp.wire import Reject
from file_transfer import FileReceiver, FileSender
from integration.bcp02.tests.cycle_fixture import Harness, encryption, h, signing
from transfer import ACK, CHUNK, Receiver, Sender, WINDOW, datagram, message_id, parse

ID = b"public stream 01"


class StreamHarness(Harness):
    def clock(self):
        # AdapterCore charges actual read time. Add the simulated schedule
        # to that same host clock so a slow read cannot outrun the next tick.
        tick = super().clock()
        tick["monotonic"] += time.monotonic()
        return tick


class TransferTests(unittest.TestCase):
    def test_loss_reordering_duplicates_backpressure_pause_and_resume(self):
        data = bytes(range(250))*4000
        sender = Sender(ID, data)
        receiver = Receiver(*sender.manifest)
        lost = set()
        now = 0
        while not sender.complete:
            now += 10
            self.assertLess(now, 200000)
            batch = sender.poll(now)
            self.assertLessEqual(len(sender.flight)+len(sender.acked), WINDOW)
            for record in reversed(batch):
                _, _, offset, *_ = parse(record)
                if offset == CHUNK and offset not in lost:
                    lost.add(offset)
                    continue
                ack = receiver.accept(record)
                self.assertEqual(receiver.accept(record), ack)
                if offset == CHUNK*9 and offset not in lost:
                    lost.add(offset)
                    sender.paused = True
                    now += 1100
                    self.assertFalse(sender.poll(now))
                    sender.paused = False
                    continue
                sender.receipt(message_id(record), ack)
                sender.receipt(message_id(record), ack)
                self.assertLessEqual(len(receiver.pending), WINDOW-1)
        self.assertEqual(lost, {CHUNK, CHUNK*9})
        self.assertEqual(data, receiver.result())
        self.assertEqual(sha256(data).digest(), sender.manifest[2])

    def test_timeouts_backoff_no_new_message(self):
        sender = Sender(ID, bytes(900))
        original = sender.poll(0)
        for t in (999, 1000, 2999, 3000, 6999):
            self.assertEqual(sender.poll(t), original if t in (1000, 3000) else [])
        with self.assertRaises(TimeoutError):
            sender.poll(7000)
        with self.assertRaises(ValueError):
            sender.poll(7100)

    def test_conflict_and_final_hash(self):
        sender = Sender(ID, bytes(200))
        receiver = Receiver(*sender.manifest)
        record, = sender.poll(0)
        ack = receiver.accept(record)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            receiver.accept(record[:-1]+b"x")
        sender.receipt(message_id(record), ack)
        last, = sender.poll(1)
        with self.assertRaisesRegex(ValueError, "digest"):
            receiver.accept(last[:-1]+b"x")
        with self.assertRaises(ValueError):
            receiver.result()
        with self.assertRaises(ValueError):
            receiver.accept(last)

    def test_invalid_receipt_or_future_record(self):
        sender = Sender(ID, bytes(2000))
        receiver = Receiver(*sender.manifest)
        record, = sender.poll(0)
        with self.assertRaisesRegex(ValueError, "mismatch"):
            sender.receipt(message_id(record), ACK.pack(ID, 128))
        with self.assertRaisesRegex(ValueError, "unsent"):
            sender.receipt(message_id(sender._chunk(128)), ACK.pack(ID, 128))
        with self.assertRaisesRegex(ValueError, "window"):
            receiver.accept(sender._chunk(WINDOW*CHUNK))
        self.assertEqual(sender.base, 0)
        with self.assertRaises(ValueError):
            sender.poll(-1)

    def test_datagram_boundary(self):
        packet = datagram(ID, bytes(136))
        self.assertEqual((len(packet), parse(packet)[-1]), (208, bytes(136)))
        for bad in (packet[:-1], packet+b"x", packet[:-1]+b"x", packet[:5]+b"1"+packet[6:]):
            with self.assertRaises(ValueError):
                parse(bad)
        with self.assertRaises(ValueError):
            datagram(ID, bytes(137))

    def test_encrypted_data_and_completed_receipts(self):
        self.encrypted_transfer(disk=False)

    def test_encrypted_file_and_completed_receipts(self):
        self.encrypted_transfer(disk=True)

    def offline_nodes(self):
        x = StreamHarness(self.enterContext(tempfile.TemporaryDirectory()))
        self.addCleanup(x.close)
        self.enterContext(patch.object(socket.socket, "connect", side_effect=AssertionError("network")))
        self.enterContext(patch.object(PinnedHTTPS, "_exchange", lambda t, *a: x.chain.exchange(t, *a)))
        return x

    def test_slow_read_and_actual_clock_rollback(self):
        x = self.offline_nodes()
        adapter = x.nodes[1].adapter
        read = adapter.read

        def delayed(*args, **kwargs):
            time.sleep(0.125)  # longer than a 100 ms fixture tick
            return read(*args, **kwargs)

        prior = x.clock()
        with patch.object(adapter, "read", delayed):
            first = x.state(1)
        self.assertEqual(x.state(1).latest.checkpoint, first.latest.checkpoint)
        with self.assertRaises(Reject) as caught:
            x.nodes[1].state(**prior)
        self.assertEqual(caught.exception.code, "TIME_UNTRUSTED")

    def encrypted_transfer(self, *, disk):
        x = self.offline_nodes()
        x.connect()
        x.advertise()
        data = bytes(range(256))*2 + b"!"
        if disk:
            root = Path(self.enterContext(tempfile.TemporaryDirectory()))
            (root/"in").write_bytes(data)
            sender = FileSender(ID, self.enterContext((root/"in").open("rb")))
            receiver = self.enterContext(FileReceiver(*sender.manifest, target=root/"out"))
        else:
            sender = Sender(ID, data)
            receiver = Receiver(*sender.manifest)
        attempts = 0
        for now in range(10):
            for raw in sender.poll(now):
                attempts += 1
                msg = message_id(raw)
                sid = x.session(1, 3)
                frame = x.nodes[1].prepare_data(plaintext=raw, path=(1,3,2),
                    edges=tuple((x.chain.edges[k],1) for k in ("ar","rb")),
                    connection=x.chain.connections["ab"], session=sid, sequence=x.sequence(sid,1),
                    message=msg, packet_id=h(f"data-{attempts}"), key=signing(1),
                    expires=x.now+60, **x.clock())
                delivery = x.deliver(frame)
                self.assertEqual(delivery.disposition, "NEW")
                ack = receiver.accept(delivery.plaintext)
                request_hash = frame.fields["request_hash"]
                result = build.receipt_plaintext(1, msg, request_hash, 2, ack)
                sid = x.session(2, 3)
                snap = x.state(2).packet
                receipt = build.packet(x.chain.binding.profile, 6, snap.checkpoint, snap.nodes[2], snap.nodes[1],
                    snap.connections[x.chain.connections["ba"]], msg, h(f"receipt-{attempts}"), result, (2,3,1),
                    tuple((x.chain.edges[k],1) for k in ("br","ra")), sid, x.sequence(sid,2), 0,
                    signing(2), signing(2), encryption(1).public_key(), issued=x.now, expires=x.now+60,
                    request_hash=request_hash)
                reply = x.return_response(receipt, "completed")
                self.assertEqual(reply.disposition, "RECEIPT")
                self.assertEqual(reply.plaintext, result)
                sender.receipt(msg, reply.plaintext[-ACK.size:])
        self.assertTrue(sender.complete)
        value = receiver.result().read_bytes() if disk else receiver.result()
        self.assertEqual((attempts, value), (5, data))
