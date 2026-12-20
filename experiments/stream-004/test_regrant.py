"""Offline STREAM-010 decisions with real notices and in-memory endpoint links."""
from copy import copy
from hashlib import shake_256
from tempfile import NamedTemporaryFile
import unittest
from unittest.mock import Mock, patch

import peer
from policy import PUBLIC, issue
from topology import path, state


PAIR = tuple(bytes([n])*32 for n in (3, 23))
SEED = bytes(range(16))
HASH = "d667aaf5c19354bfaa49eed14b1d9a4a4baa786a4927a1247a6d307ac6ba3b3e"
GRANT = dict(Op="regrant", Revision=2, Until=5_000_000)


def config(source):
    lanes = []
    for i, base in enumerate((3, 23)):
        nodes = list(path(base, 0, source))
        port = dict(Peer=nodes[1 if source == 2 else -2], FD=i+3, Send="fe"*32, Read="ff"*32)
        lanes.append(dict(ID=i, Nodes=nodes, Context=PAIR[i].hex(), Data=f"4{i}"*32,
                          Ack=f"5{i}"*32, Ports=[port]))
    cfg = dict(Profile="STREAM-010", Node=2, Source=source, Origin=0, Total=40961, Hash=HASH,
               Lanes=lanes, Pair=[c.hex() for c in PAIR], Public=PUBLIC.hex(),
               Base=state().packet.checkpoint.encode().hex(), Initial=issue(source, PAIR, "base").hex())
    if source == 2:
        cfg["Seed"] = SEED.hex()
    return cfg


class Regrant(unittest.TestCase):
    def worker(self, source, file=None):
        cfg = config(source)
        sockets = []
        for lane in cfg["Lanes"]:
            sock = Mock(family=17, type=peer.socket.SOCK_RAW)
            sock.getsockname.return_value = (f"r2p{lane['Ports'][0]['Peer']}", 0x88b6)
            sock.send.side_effect = len
            sockets.append(sock)
        with patch.object(peer.socket, "AF_PACKET", 17, create=True), \
                patch.object(peer.socket, "socket", side_effect=sockets):
            worker = peer.Worker(cfg, file)
        worker.now = Mock(return_value=1_000_000)
        self.assertEqual(worker.act(dict(Op="start", Until=4_000_000)), "ok")
        self.assertTrue(all(worker.permitted(lane) for lane in worker.lanes))
        return worker

    def updated(self, w, mode):
        raw = issue(2 if w.sender else 1, PAIR, mode)
        if w.sender:
            self.assertEqual(w.act(dict(Op="install", Raw=raw.hex())), mode)
        for i, lane in enumerate(w.lanes):
            if w.sender:
                self.assertEqual(w.act(dict(Op="announce", Lane=i)), "ok")
                lane.sock.send.assert_called_once_with(peer.notice(lane.tx, raw))
            else:
                with patch.object(w, "read", return_value=peer.notice(lane.rx, raw)):
                    self.assertEqual(w.act(dict(Op="update", Lane=i)), "duplicate" if i else mode)
            if i == 0:
                with self.assertRaises(ValueError):
                    w.act({"Op": "stale"})
            with self.assertRaises(ValueError):
                w.act(GRANT)
        self.assertEqual(w.act({"Op": "stale"}), "stale")
        with self.assertRaises(ValueError):
            w.act({"Op": "stale"})
        for i, lane in enumerate(w.lanes):
            self.assertFalse(w.permitted(lane))
            lane.sock.send.reset_mock()
            self.assertEqual(w.act(dict(Op="send" if w.sender else "deliver", First=0, Lane=i)),
                             "denied")
            lane.sock.send.assert_not_called()
            lane.sock.recvfrom.assert_not_called()

    def test_file_inputs_and_pins(self):
        for source, change in [(1, dict(Seed=None)), (2, dict(Seed=SEED.hex().upper())),
                               (2, dict(Seed=None)), (2, dict(Hash="ab"*32)),
                               (1, dict(Fault=None)), (1, dict(Total=1_000_000_000)),
                               (1, dict(Pair=[c.hex() for c in reversed(PAIR)])),
                               (2, dict(Initial=issue(2, PAIR[::-1], "base").hex()))]:
            with self.subTest(source=source, change=change), self.assertRaises(ValueError):
                peer.Worker(config(source) | change, None)

    def test_reject_revival_and_bad_extensions(self):
        w = self.worker(2)
        self.updated(w, "keep")
        with self.assertRaises(ValueError):
            w.act(dict(Op="probe"))
        for bad in (dict(Revision=1), dict(Revision=2.0), dict(Until=4_000_000), dict(Until=5_500_001)):
            with self.assertRaises(ValueError):
                w.act(GRANT | bad)
        w.now.return_value = 4_000_000
        with self.assertRaises(ValueError):
            w.act(GRANT)
        self.assertEqual([lane.until for lane in w.lanes], [4_000_000]*2)

    def test_withdrawal(self):
        for source in (1, 2):
            for mode in ("data", "ack"):
                with self.subTest(source=source, mode=mode):
                    w = self.worker(source)
                    self.updated(w, mode)
                    with self.assertRaises(ValueError):
                        w.act(GRANT)
                    self.assertEqual(w.act(dict(Op="probe")), "denied")

    def test_regrant_and_opaque_transfer(self):
        with NamedTemporaryFile() as file:
            tx, rx = self.worker(2), self.worker(1, file)
            for w in (tx, rx):
                self.updated(w, "keep")
                self.assertEqual(w.act(GRANT), "ok")
                self.assertEqual(w.act(dict(Op="probe")), "allowed")
                self.assertTrue(all(w.permitted(lane) and lane.until == GRANT["Until"]
                                    for lane in w.lanes))
                with self.assertRaises(ValueError):
                    w.act(GRANT | {"Until": 5_000_001})
            for first in range(0, tx.total, peer.BATCH):
                i = int(first > 0)
                sender, receiver = tx.lanes[i], rx.lanes[i]
                check = copy(sender.tx)
                end = min(first+peer.BATCH, tx.total)
                expected = shake_256(SEED+first.to_bytes(4, "big")).digest(end-first)
                self.assertEqual(tx.act(dict(Op="send", Lane=i, First=first)), "ok")
                chunks = []
                for call in sender.sock.send.call_args_list:
                    start, pos, data = check.unseal(tx.total, call.args[0])
                    self.assertEqual((start, pos), (first, first+len(chunks)*peer.CHUNK))
                    check.frames += 1
                    chunks.append(data)
                self.assertEqual(b"".join(chunks), expected)
                sender.sock.send.reset_mock()
                inputs = iter(enumerate(chunks))

                def read(lane):
                    index, payload = next(inputs)
                    return lane.rx.seal(rx.total, first, first+index*peer.CHUNK, payload)

                ack = copy(receiver.tx)
                with patch.object(rx, "read", side_effect=read):
                    self.assertEqual(rx.act(dict(Op="deliver", Lane=i, First=first)), "ok")
                packet = receiver.sock.send.call_args.args[0]
                body = tx.digest if end == tx.total else b""
                self.assertEqual(ack.unseal(tx.total, packet), (first, end, body))
                with patch.object(tx, "read", return_value=sender.rx.seal(tx.total, first, end, body)):
                    self.assertEqual(tx.act(dict(Op="receipt", Lane=i, First=first)), "ok")
            self.assertTrue(rx.receiver.verified)
            self.assertEqual((tx.position, rx.position, rx.receiver.duplicates), (40961, 40961, 0))
