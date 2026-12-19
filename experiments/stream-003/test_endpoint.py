"""Offline STREAM-003 and STREAM-007 endpoint tests. No network devices."""

import hashlib
import hmac
import io
import tempfile
import unittest
from unittest.mock import Mock, patch

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import endpoint as ep


def config(source=1, node=2):
    paths = [[1, 3, 4, 7, 13, 19, 22, 2], [1, 23, 24, 27, 33, 39, 42, 2]]
    lanes = []
    for i, path in enumerate(paths):
        peer = path[1] if node == 1 else path[-2]
        port = dict(Peer=peer, FD=i + 3, Send="fe" * 32, Read="ff" * 32)
        lanes.append(dict(ID=i, Nodes=path if source == 1 else path[::-1], Ports=[port],
                          Context=f"3{i}" * 32, Data=f"4{i}" * 32, Ack=f"5{i}" * 32))
    return dict(Node=node, Source=source, Lanes=lanes, Origin=100, Total=40961,
                Hash=ep.source_digest(40961).hex())


class Wire(unittest.TestCase):
    def test_digest(self):
        self.assertEqual(ep.source_digest(40961),
                         hashlib.sha256((bytes(range(251)) * 164)[:40961]).digest())

    def test_config(self):
        for source in (1, 2):
            for node in (1, 2):
                primary, alternate = ep.config_lanes(config(source, node))
                self.assertEqual(primary.rx.kind, ep.ACK if node == source else ep.DATA)
                self.assertEqual(alternate.rx.hop, 6)
                self.assertEqual((primary.peer, alternate.peer), (3, 23) if node == 1 else (22, 42))
        for field in ("Context", "Data", "Ack"):
            cfg = config()
            cfg["Lanes"][0][field] = cfg["Lanes"][1][field]
            with self.assertRaises(ValueError):
                ep.config_lanes(cfg)
        cfg = config()
        cfg["Lanes"][1]["Nodes"][3] = 7
        with self.assertRaises(ValueError):
            ep.config_lanes(cfg)

    def test_grants(self):
        lane = ep.config_lanes(config())[0]
        lane.grant(4_500_000, 0)
        lane.grant(5_000_000, 1_000_000)
        for until, now in [(5_000_000, 2_000_000), (9_000_001, 4_500_000),
                           (5_000_001, 5_000_000), (False, 1)]:
            with self.assertRaises(ValueError):
                lane.grant(until, now)
        with self.assertRaises(ValueError):
            ep.config_lanes(config())[1].grant(190_000_001, 189_000_000)

    def test_actual_frame(self):
        chan = ep.config_lanes(config())[0].rx
        data = bytes(range(251)) * 5 + bytes(range(25))
        raw = chan.seal(40961, 0, 0, data)
        self.assertEqual(len(raw), 1418)
        self.assertEqual(raw[:22], bytes.fromhex("02000000000202000000001688b64958423201060008"))
        self.assertEqual(raw[22:54], b"\x30" * 32)
        self.assertEqual(raw[54:78], b"\0" * 23 + b"\1")
        self.assertEqual(AESGCM(b"\x40" * 32).decrypt(raw[78:90], raw[90:-32],
                                                     raw[14:19] + raw[20:70]), data)
        self.assertEqual(raw[-32:], hmac.digest(b"\xff" * 32, raw[:-32], "sha256"))
        self.assertEqual(chan.unseal(40961, raw), (0, 0, data))
        chan.record(raw)
        self.assertEqual(chan.digest.digest(), hashlib.sha256(b"\x05\x8a" + raw).digest())
        with self.assertRaises(ValueError):
            chan.unseal(40961, raw)

    def test_reject_even_with_valid_hop_mac(self):
        chan = ep.config_lanes(config())[0].rx
        raw = chan.seal(40961, 0, 0, ep.pattern(0, 1280))
        for i in [0, 11, 12, 14, 18, 19, 21, 22, 61, 69, 77, 78, 91, len(raw) - 33]:
            with self.subTest(index=i):
                body = raw[:i] + bytes([raw[i] ^ 1]) + raw[i + 1:-32]
                bad = body + hmac.digest(chan.link_key, body, "sha256")
                with self.assertRaises((ValueError, InvalidTag)):
                    chan.unseal(40961, bad)
        for bad in (b"", raw[:-1], raw + b"x", raw[:-32] + bytes(32)):
            with self.assertRaises(ValueError):
                chan.unseal(40961, bad)

    def test_trailing_chunk_and_ack(self):
        data, ack = ep.config_lanes(config())[0].rx, ep.config_lanes(config())[0].tx
        for chan, first, pos, body in [(data, 40960, 40960, b"x"), (ack, 0, 10240, b""),
                                        (ack, 40960, 40961, bytes(32))]:
            self.assertEqual(chan.unseal(40961, chan.seal(40961, first, pos, body)),
                             (first, pos, body))
        self.assertEqual(ep.shape(1_000_000_000, ep.DATA, 999997440, 999998720), (2, 1280))
        for chan, first, pos, body in [(ack, 0, 10240, b"x"), (ack, 40960, 40961, b""),
                                        (ack, 0, 10239, b""), (data, 40960, 40961, b""),
                                        (data, 40960, 40960, b"xx"), (data, 1, 1, bytes(1280))]:
            with self.assertRaises(ValueError):
                chan.seal(40961, first, pos, body)


class MemoryFile(io.BytesIO):
    name = "test-object"

    def fileno(self):
        return 81


def deliver(state, lane, first, count=8):
    result = []
    for pos in range(first, min(first + count * ep.CHUNK, state.total), ep.CHUNK):
        result.append(state.accept(lane, 50, first, pos,
                                   ep.pattern(pos, min(ep.CHUNK, state.total - pos))))
    return result


class Recovery(unittest.TestCase):
    def test_opaque_file_and_lab_pattern_are_separate(self):
        head, tail = b"\xff" * ep.CHUNK, b"\x00"
        total = len(head) + len(tail)
        digest = hashlib.sha256(head + tail).digest()
        lab = ep.Receiver(MemoryFile(), total, digest)
        with self.assertRaises(ValueError):
            lab.accept(0, 0, 0, 0, head)
        self.assertEqual((lab.file.getvalue(), lab.frontier), (b"", 0))

        with tempfile.NamedTemporaryFile() as file:
            rx = ep.OpaqueReceiver(file, total, digest)
            self.assertIsNone(rx.accept(0, 0, 0, 0, head))
            self.assertEqual(rx.accept(0, 1, 0, ep.CHUNK, tail), digest)
            self.assertTrue(rx.verified)
            self.assertIsNone(rx.accept(1, 2, 0, 0, head))
            self.assertEqual((rx.position, rx.frontier), (ep.CHUNK, total))
            self.assertEqual(rx.accept(1, 3, 0, ep.CHUNK, tail), digest)
            self.assertEqual(rx.duplicates, 2)
            file.seek(0)
            self.assertEqual(file.read(), head + tail)

    def test_opaque_file_requires_the_declared_digest(self):
        with tempfile.NamedTemporaryFile() as file:
            rx = ep.OpaqueReceiver(file, 1, hashlib.sha256(b"a").digest())
            with self.assertRaises(ValueError):
                rx.accept(0, 0, 0, 0, b"b")
            self.assertFalse(rx.verified)

    def test_backup_renewals_during_final_timeout(self):
        worker = ep.Endpoint.__new__(ep.Endpoint)
        worker.lanes = ep.config_lanes(config())
        worker.total, worker.samples = 40961, []
        primary, alternate = worker.lanes
        for lane in worker.lanes:
            lane.sock = Mock()
            lane.grant(4_500_000, 0)
        worker.controls = iter([[dict(ID=1, Until=at + 4_500_000)]
                                for at in (1_500_000, 3_000_000, 4_600_000)])
        alternate.sock.recv.return_value = alternate.rx.seal(
            worker.total, 40960, 40960, ep.pattern(40960, 1)
        )
        clock = 0
        worker.now = lambda: clock
        timeline = iter([(1_500_000, 0), (3_000_000, 0), (4_600_000, 0),
                         (5_000_200, alternate.fd)])

        def wait(read, write, error, timeout):
            nonlocal clock
            self.assertEqual(primary.fd in read, clock < 4_500_000)
            self.assertIn(alternate.fd, read)
            self.assertAlmostEqual(timeout, (6_000_000 - clock) / 1e6)
            clock, fd = next(timeline)
            return [fd], [], []

        with patch("endpoint.select.select", side_effect=wait):
            packet = worker.receive(6_000_000)
        self.assertEqual(packet, (1, 5_000_200, 40960, 40960, ep.pattern(40960, 1)))
        self.assertEqual(alternate.until, 9_100_000)
        primary.sock.recv.assert_not_called()
        with self.assertRaises(ValueError):
            worker.send(0, 40960, 40961, bytes(32))
        primary.sock.send.assert_not_called()

    def test_every_prefix(self):
        for lost_after in range(9):
            with self.subTest(prefix=lost_after):
                state = ep.Receiver(MemoryFile(), 40961, b"")
                deliver(state, 0, 0)
                deliver(state, 0, 10240, lost_after)
                self.assertEqual(deliver(state, 1, 10240), [None] * 7 + [b""])
                self.assertEqual(state.events,
                                 dict(switch_us=50, first=10240, frontier=10240 + lost_after * 1280))
                self.assertEqual(state.duplicates, lost_after)
                self.assertEqual(state.file.getvalue(), (bytes(range(251)) * 82)[:20480])
                self.assertEqual(deliver(state, 1, 20480)[-1], b"")

    def test_final_receipt_loss(self):
        for total in (1, 1280, 1281, 10240, 10241):
            with self.subTest(total=total):
                file = MemoryFile()
                digest = ep.source_digest(total)
                state = ep.Receiver(file, total, digest)
                with patch("endpoint.os.fsync") as sync, patch(
                    "builtins.open", side_effect=lambda *a: io.BytesIO(file.getvalue())
                ) as reopen:
                    for first in range(0, total, 10240):
                        answer = deliver(state, 0, first)
                    self.assertEqual(answer[-1], digest)
                    self.assertEqual(deliver(state, 1, first), answer)
                    self.assertEqual(state.duplicates, len(answer))
                    self.assertEqual(file.getvalue(), (bytes(range(251)) * 42)[:total])
                    sync.assert_called_once_with(81)
                    reopen.assert_called_once_with("test-object", "rb")

    def test_wrong_reopened_file(self):
        state = ep.Receiver(MemoryFile(), 1, ep.source_digest(1))
        with patch("endpoint.os.fsync"), patch("builtins.open", return_value=io.BytesIO(b"x")):
            with self.assertRaises(ValueError):
                deliver(state, 0, 0)
        self.assertFalse(state.verified)

    def test_reject_invalid_transitions(self):
        for lane, first, pos in [(0, 10240, 10240), (1, 0, 0), (1, 10240, 11520),
                                 (1, 20480, 20480), (0, 10240, 12800)]:
            state = ep.Receiver(MemoryFile(), 40961, b"")
            deliver(state, 0, 0)
            deliver(state, 0, 10240, 1)
            with self.assertRaises(ValueError):
                state.accept(lane, 1, first, pos, ep.pattern(pos, 1280))
        state = ep.Receiver(MemoryFile(), 40961, b"")
        deliver(state, 0, 0)
        deliver(state, 0, 10240)
        with self.assertRaises(ValueError):
            deliver(state, 1, 0)
        deliver(state, 1, 10240, 1)
        with self.assertRaises(ValueError):
            state.accept(0, 2, 10240, 11520, ep.pattern(11520, 1280))

    def test_changed_duplicate(self):
        state = ep.Receiver(MemoryFile(), 40961, b"")
        deliver(state, 0, 0, 2)
        with self.assertRaises(ValueError):
            state.accept(1, 42, 0, 0, bytes(1280))
        self.assertEqual(state.duplicates, 0)
        self.assertEqual(state.file.getvalue(), ep.pattern(0, 2560))


class ClockedSender(ep.Endpoint):
    def __init__(self, losses):
        self.losses = losses
        self.clock = 10
        self.events = {}
        self.log = []
        self.lanes = [Mock(until=10_000_000), Mock(until=10_000_000)]
        self.total = 40961
        self.digest = ep.source_digest(self.total)

    def now(self):
        return self.clock

    def send(self, index, first, position, data, *, deadline):
        self.log.append((index, first, position))

    def receive(self, deadline):
        index, first, pos = self.log[-1]
        if (index, first) in self.losses:
            self.clock = deadline
            return None
        self.clock += 12
        end = min(pos + 1280, self.total)
        return index, self.clock, first, end, self.digest if end == self.total else b""


class FileProfile(unittest.TestCase):
    seed = bytes(range(16))
    digest = "d667aaf5c19354bfaa49eed14b1d9a4a4baa786a4927a1247a6d307ac6ba3b3e"

    def endpoint(self, cfg):
        with patch.object(ep, "socket") as sockets:
            sock = sockets.socket.return_value
            sock.family, sock.type = sockets.AF_PACKET, sockets.SOCK_RAW
            return ep.Endpoint(cfg, iter(()))

    def test_role_inputs(self):
        cfg = dict(config(), Profile="STREAM-007", Hash="00" * 32)
        self.assertIs(self.endpoint(cfg).receiver, ep.OpaqueReceiver)
        self.assertEqual(self.endpoint(cfg).initial_wait, 12)
        self.assertEqual(self.endpoint(config()).initial_wait, 5)
        self.assertIs(self.endpoint(config()).receiver, ep.Receiver)
        for bad in (dict(cfg, Seed=self.seed.hex()), dict(cfg, Seed=None), dict(cfg, Fault="final"),
                    dict(cfg, Hash="00"), dict(config(), Seed=self.seed.hex())):
            with self.assertRaises(ValueError):
                self.endpoint(bad)
        cfg = dict(config(source=2), Profile="STREAM-007", Hash=self.digest)
        for bad in (cfg, dict(cfg, Seed="00"), dict(cfg, Seed=self.seed.hex().upper())):
            with self.assertRaises(ValueError):
                self.endpoint(bad)

    def test_sender_checks_the_opening_before_ready(self):
        cfg = dict(config(source=2), Profile="STREAM-007", Seed=self.seed.hex())
        worker = self.endpoint(cfg)
        worker.start = Mock()
        with self.assertRaises(ValueError):
            worker.run(2)
        worker.start.assert_not_called()
        self.assertEqual(ep.source_digest(worker.total, worker.seed).hex(), self.digest)

    def test_file_retry_and_readback(self):
        for lost, duplicates in ((20480, 7), (40960, 1)):
            with self.subTest(lost=lost):
                sender = ClockedSender({(0, lost)})
                sender.seed = self.seed
                sender.digest = bytes.fromhex(self.digest)
                receiver = self.endpoint(dict(config(), Profile="STREAM-007", Hash=self.digest))
                packets = []

                def send(index, first, pos, data, *, deadline):
                    sender.log.append((index, first, pos))
                    if not (index == 0 and lost == 20480 and pos == lost + 7 * ep.CHUNK):
                        packets.append((index, sender.clock, first, pos, data))

                sender.send = send
                with patch.object(ep.hashlib, "shake_256", wraps=hashlib.shake_256) as generate:
                    sender.transmit()
                self.assertEqual(generate.call_count, 5)
                receiver.receive = Mock(side_effect=packets)
                receiver.send = Mock()
                with tempfile.NamedTemporaryFile() as file, patch.object(
                    ep, "pattern", side_effect=AssertionError("receiver inspected the generator")
                ):
                    receiver.store(file)
                    self.assertEqual(file.seek(0, 2), sender.total)
                self.assertEqual(receiver.duplicates, duplicates)
                self.assertEqual(receiver.events["first"], lost)
                self.assertEqual(receiver.send.call_count, 5 + (lost == 40960))
                receiver.send.assert_called_with(1, 40960, 40961, sender.digest)

    def test_reopened_file_length_even_when_digest_matches(self):
        with tempfile.NamedTemporaryFile() as file:
            file.write(b"ab")
            file.seek(0)
            state = ep.OpaqueReceiver(file, 1, hashlib.sha256(b"ab").digest())
            with self.assertRaises(ValueError):
                state.accept(0, 0, 0, 0, b"a")
            self.assertFalse(state.verified)


class Sender(unittest.TestCase):
    def test_expired_alternate_stops_before_switch(self):
        sender = ClockedSender({(0, 0)})
        sender.lanes[1].until = sender.clock + 1_000_000
        with self.assertRaises(ValueError):
            sender.transmit()
        self.assertEqual(sender.events, {})
        self.assertEqual([lane for lane, _, _ in sender.log], [0]*8)

    def test_data_deadline_after_sealing(self):
        sender = ep.Endpoint.__new__(ep.Endpoint)
        sender.total = 40961
        sender.lanes = ep.config_lanes(config(source=1, node=1))
        lane = sender.lanes[0]
        lane.grant(4_000_000, 0)
        lane.sock = Mock()
        lane.sock.send.side_effect = len
        sender.now = Mock(return_value=0)
        seal = lane.tx.seal
        times = iter((999_999, 1_000_000))

        def delayed(*args):
            raw = seal(*args)
            sender.now.return_value = next(times)
            return raw

        with patch.object(lane.tx, "seal", side_effect=delayed), self.assertRaises(ValueError):
            sender.transmit()
        lane.sock.send.assert_called_once()
        self.assertEqual(lane.tx.frames, 1)

    def test_ack_acceptance_after_body_check(self):
        # Exercise the original path, the retry itself and a later batch on lane 1.
        for lost in (None, 40960, 0):
            for lease in (False, True):
                for delta in (-1, 0):
                    with self.subTest(lost=lost, lease=lease, delta=delta):
                        self.check_acceptance(lost, lease, delta)

    def check_acceptance(self, lost, lease, delta):
        sender = ClockedSender(set() if lost is None else {(0, lost)})
        receive = sender.receive
        clock = Mock()

        class Body(bytes):
            def __eq__(self, expected):
                valid = super().__eq__(expected)
                sender.now = clock  # Time passes while checking the final digest.
                return valid

        def delayed(deadline):
            packet = receive(deadline)
            if packet is None or packet[3] != sender.total:
                return packet
            lane = sender.lanes[packet[0]]
            if lease:
                lane.until = sender.clock + 100
            clock.return_value = min(deadline, lane.until) + delta
            return (*packet[:-1], Body(packet[-1]))

        sender.receive = delayed
        if delta == 0:
            with self.assertRaises(ValueError):
                sender.transmit()
            if lost == 40960:
                self.assertNotIn("recovered", sender.events)
        else:
            sender.transmit()
            if lost == 40960:
                self.assertEqual(sender.events["recovered"], clock.return_value)
        clock.assert_called_once_with()

    def test_timers(self):
        for lost in (0, 10240, 20480, 30720, 40960):
            sender = ClockedSender({(0, lost)})
            sender.transmit()
            event = sender.events
            self.assertEqual(event["offset"], lost)
            self.assertEqual(event["retry"] - event["attempt"], 5000000 if lost == 40960 else 1000000)
            self.assertEqual(event["recovered"] - event["retry"], 12)
            self.assertEqual([p for i, _, p in sender.log if i == 1], list(range(lost, 40961, 1280)))
        sender = ClockedSender(set())
        sender.transmit()
        self.assertEqual(sender.events, {})

    def test_second_timeout(self):
        for lost in (0, 20480, 40960):
            with self.assertRaises(ValueError):
                ClockedSender({(0, 0), (1, lost)}).transmit()


if __name__ == "__main__":
    unittest.main()
