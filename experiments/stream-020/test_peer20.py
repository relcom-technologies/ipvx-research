"""Exercise grouped endpoints with a local file, fake clocks and no sockets."""
from base64 import b64decode
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import peer20 as ep
from endpoint import Direction

B, C, W = ep.BATCH, ep.CHUNK, ep.GROUP
SEED = bytes(range(16))
DIGEST = bytes.fromhex("92247e3fb2be791d972786d5b8e2781b99e378fbdd46c4fe9df615d60034d73a")


def config(source):
    items = []
    for i, nodes in enumerate(([1, 3, 4, 7, 13, 19, 22, 2], [1, 23, 24, 27, 33, 39, 42, 2])):
        port = dict(Peer=nodes[-2], FD=i+3, Send="fe"*32, Read="ff"*32)
        items.append(dict(ID=i, Nodes=nodes if source == 1 else nodes[::-1], Ports=[port],
                          Context=f"3{i}"*32, Data=f"4{i}"*32, Ack=f"5{i}"*32))
    cfg = dict(Node=2, Source=source, Profile="STREAM-020", Total=ep.SHORT, Origin=100,
               Hash=DIGEST.hex(), Lanes=items)
    if source == 2:
        cfg["Seed"] = SEED.hex()
    return cfg


class Sender(ep.Peer):
    """Supply exact ordered responses after the peer sends the group."""

    def __init__(self, fault=None):
        self.now_us = 100
        self.fault = fault
        self.lanes = [SimpleNamespace(until=12_000_000) for _ in range(2)]
        self.total, self.seed, self.digest = ep.SHORT, SEED, DIGEST
        self.events, self.groups = {}, []
        self.frames, self.pending, self.delivered, self.reads = [], [], [], []

    def now(self):
        return self.now_us

    def sleep(self, seconds):
        self.now_us += round(seconds*1_000_000)

    def send(self, index, first, position, data, *, deadline):
        self.frames.append((index, self.now(), first, position, data))
        self.now_us += 1
        affected = W <= first < 2*W and index == 0
        if affected and self.fault == "prefix" and position >= W+7*C:
            return
        self.delivered.append(self.frames[-1])
        stop = min(first+B, self.total)
        if position+len(data) == stop:
            if affected and (self.fault == "acks" or self.fault == "partial" and first > W):
                return
            if self.fault == "final" and first >= 2*W:
                return
            self.pending.append((index, first, stop, self.digest if stop == self.total else b""))

    def receive(self, deadline):
        self.reads.append((len(self.frames), deadline))
        if not self.pending:
            self.now_us = deadline
            return None
        index, first, stop, body = self.pending.pop(0)
        self.now_us += 3
        return index, self.now(), first, stop, body

    def transfer(self):
        with patch.object(ep.time, "sleep", self.sleep):
            self.transmit()


class Groups(unittest.TestCase):
    def receive(self, sender):
        peer = object.__new__(ep.Peer)
        peer.total, peer.digest = ep.SHORT, DIGEST
        peer.now = lambda: 0
        peer.receive = Mock(side_effect=sender.delivered)
        peer.send = Mock()
        with tempfile.NamedTemporaryFile() as f:
            peer.store(f)
            self.assertEqual(f.seek(0, 2), ep.SHORT)
        self.assertEqual(peer.receive.call_count, len(sender.delivered))
        self.assertEqual(peer.send.call_args.args[1:], (69*B, ep.SHORT, DIGEST))
        return peer

    def test_control_and_pacing(self):
        s = Sender()
        s.transfer()
        self.assertEqual(len(s.frames), 553)
        self.assertEqual([n for n, _ in s.reads], [256]*32+[512]*32+[553]*6)
        self.assertEqual([row[:3] for row in s.groups], [[0, 0, W], [0, W, 2*W], [0, 2*W, ep.SHORT]])
        for i, (_, _, _, start, sent, first, last) in enumerate(s.groups):
            timeout = 5_000_000 if i == 2 else 1_000_000
            self.assertEqual(s.reads[32*i][1], start+timeout)
            self.assertTrue(start < sent < first < last < start+timeout)
        self.assertEqual([s.frames[i][1] for i in range(0, 256, 16)],
                         [100+i*500 for i in range(16)])
        receiver = self.receive(s)
        self.assertEqual((s.events, receiver.events, receiver.duplicates), ({}, {}, 0))
        self.assertEqual(receiver.send.call_count, 70)

    def test_retry_after_prefix_and_all_ack_loss(self):
        for fault, retained in (("prefix", 7), ("acks", 256)):
            with self.subTest(fault=fault):
                s = Sender(fault)
                s.transfer()
                self.assertEqual(len(s.groups), 4)
                primary, retry = s.groups[1:3]
                self.assertEqual(primary[:3], [0, W, 2*W])
                self.assertEqual(primary[5:], [0, 0])
                self.assertEqual(retry[:3], [1, W, 2*W])
                self.assertEqual(retry[3], primary[3]+1_000_000)
                self.assertEqual(s.events, dict(attempt=primary[3], offset=W,
                                                retry=retry[3], recovered=retry[5]))
                self.assertEqual(s.reads[33][1], primary[3]+2_000_000)
                self.assertEqual([r[2:] for r in s.frames[256:512]],
                                 [r[2:] for r in s.frames[512:768]])
                receiver = self.receive(s)
                self.assertEqual(receiver.duplicates, retained)
                self.assertEqual(receiver.events["frontier"], W+retained*C)
                self.assertEqual(receiver.events["first"], W)
                acks = [call.args for call in receiver.send.call_args_list if call.args[0] == 1]
                self.assertEqual(acks[:32], [(1, i, i+B, b"") for i in range(W, 2*W, B)])

    def test_no_retry_after_partial_confirmation_or_last_group(self):
        for fault in ("partial", "final"):
            s = Sender(fault)
            with self.subTest(fault=fault), self.assertRaises(ValueError):
                s.transfer()
            self.assertEqual(s.events, {})
            self.assertTrue(all(f[0] == 0 for f in s.frames))

    def test_ack_binding_deadline_and_grant(self):
        for index, first, stop, data, now, grant in (
            (1, 0, B, b"", 3, 10), (0, B, 2*B, b"", 3, 10),
            (0, 0, 2*B, b"", 3, 10), (0, 0, B, DIGEST, 3, 10),
            (0, 0, B, b"", 10, 11), (0, 0, B, b"", 9, 9)):
            s = Sender()
            s.lanes[0].until = grant
            s.now_us = now
            s.receive = Mock(return_value=(index, 2, first, stop, data))
            with self.assertRaises(ValueError):
                s.acknowledgements(0, 0, B, 1, 10)
        s = Sender()
        s.receive = Mock(return_value=(0, 100, 69*B, ep.SHORT, b""))
        with self.assertRaises(ValueError):
            s.acknowledgements(0, 69*B, ep.SHORT, 90, 110)

    def test_reject_silent_backup_or_expired_permission(self):
        for mode in ("silent", "expired"):
            s = Sender("acks")
            if mode == "expired":
                s.lanes[1].until = 20_000
            else:
                receive = s.receive

                def drop(deadline):
                    if s.frames[-1][0]:
                        s.now_us = deadline
                        return None
                    return receive(deadline)

                s.receive = drop
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                s.transfer()
            self.assertEqual(any(f[0] == 1 for f in s.frames), mode == "silent")

    def test_reject_out_of_window_and_conflicting_replay(self):
        with tempfile.NamedTemporaryFile() as f:
            def at_frontier(frontier):
                f.seek(0)
                state = ep.GroupReceiver(f, ep.SHORT, DIGEST)
                for pos in range(0, frontier, C):
                    state.accept(0, 10, pos//B*B, pos, bytes(C))
                return state
            for frontier, pos in ((W, B), (W+C, 0), (W-C, W), (2*W, 2*W)):
                with self.subTest(frontier=frontier, pos=pos), self.assertRaises(ValueError):
                    at_frontier(frontier).accept(1, 20, pos, pos, bytes(C))
            with self.assertRaises(ValueError):
                at_frontier(W+C).accept(1, 20, W, W, b"!"*C)
            state = at_frontier(W)
            state.accept(1, 20, W, W, bytes(C))
            with self.assertRaises(ValueError):
                state.accept(0, 21, W, W+C, bytes(C))

    def test_input_roles_and_capture_bounds(self):
        for source in (1, 2):
            cfg = config(source)
            self.assertEqual(len(ep.lanes_for(cfg)), 2)
            self.assertEqual(len(ep.lanes_for(dict(cfg, Total=ep.LARGE))), 2)
            for bad in (dict(Fault="prefix7"), dict(Total=40961), dict(Profile="STREAM-007"),
                        dict(Node=1), dict(Source=True)):
                with self.assertRaises(ValueError):
                    ep.lanes_for(dict(cfg, **bad))
        with self.assertRaises(ValueError):
            ep.lanes_for(dict(config(1), Seed=SEED.hex()))
        self.assertEqual(len(ep.captures(ep.SHORT)), 70)
        self.assertEqual(ep.captures(ep.LARGE),
                         {0, 499701760, 499712000, 500029440, 500039680, 999997440})
        s = object.__new__(ep.Peer)
        s.samples = [None]*1025
        with patch.object(ep.Endpoint, "receive", return_value=None), self.assertRaises(ValueError):
            s.receive(100)

    def test_in_memory_wire_and_sample_on_each_lane(self):
        for source in (1, 2):
            cfg = config(source)
            with patch.object(ep, "socket") as sockets:
                fake = sockets.socket.return_value
                fake.family, fake.type = sockets.AF_PACKET, sockets.SOCK_RAW
                peer = ep.Peer(cfg, iter(()))
            peer.now = lambda: 10
            for lane in peer.lanes:
                lane.grant(100, 0)
                rx = lane.rx
                upstream = Direction(lane.peer, 2, rx.kind, 6, rx.context, rx.link_key, rx.cipher)
                pos, payload = (B, b"") if source == 2 else (0, bytes(C))
                raw = upstream.seal(peer.total, 0, pos, payload)
                fake.recv.return_value = raw
                with patch("endpoint.select.select", return_value=([lane.fd], [], [])):
                    self.assertEqual(peer.receive(20), (lane.id, 10, 0, pos, payload))
                    self.assertEqual(b64decode(peer.samples[-1]["raw"]), raw)
                    with self.assertRaises(ValueError):
                        peer.receive(20)
            self.assertEqual(len(peer.samples), 2)

    def test_sender_checks_opening_before_ready(self):
        s = Sender()
        s.node = 2
        s.digest = bytes(32)
        s.start = Mock()
        with self.assertRaises(ValueError):
            s.run(2)
        s.start.assert_not_called()


if __name__ == "__main__":
    unittest.main()
