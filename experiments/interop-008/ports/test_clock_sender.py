"""Exercise sender-owned timers on private pipes, without a receiver or network."""
from contextlib import contextmanager, ExitStack
import os
import tempfile
from time import monotonic_ns

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from exercise import bounded, worker
from fixture import BATCH, CHUNK, FILES, GRANT, TOTAL, config, fixtures
from peer import ACK, Direction
from support import PortTest


class ClockSender(PortTest):
    @contextmanager
    def sender(self, source, alternate=GRANT):
        paths, keys = fixtures(source, os.urandom(16))
        paths[1]["until"] = alternate
        setup = config(source, True, paths, keys)
        # A valid first ACK on the primary's last edge, also used after a switch.
        path = paths[0]
        node, peer = path["nodes"][:2]
        edge = Direction(peer, node, ACK, 6, path["context"], path["reverse"][0],
                         AESGCM(keys[0]["ack"]))
        ack = edge.seal(TOTAL, 0, BATCH, b"").hex()
        with tempfile.TemporaryDirectory() as work, \
                worker(self.tools[0], work, source, True, setup, auto=True) as tx:
            yield tx, ack

    def stopped(self, tx):
        self.assertEqual(tx.read(), {"error": "STOP"})
        self.assertEqual(tx.process.wait(timeout=5), 1)
        self.assertEqual(tx.process.stdout.read(), b"")

    def batch(self, event, lane, first=0):
        self.assertEqual(event.keys(), {"op", "first", "lane", "at", "deadline", "frames"})
        self.assertEqual((event["op"], event["lane"], event["first"]), ("batch", lane, first))
        self.assertEqual(len(event["frames"]), BATCH // CHUNK)
        self.assertGreaterEqual(event["at"], 0)
        self.assertLess(event["at"], event["deadline"])
        if lane == 0:
            self.assertEqual(event["deadline"], event["at"] + 1_000_000)

    def test_strict_start_and_input_limit(self):
        for source in FILES:
            for line in (b'{"op":"start","now":0}\n', b'{"op":"start","op":"start"}\n',
                         b'{"op":"send"}\n', b'{"op":}\n', b'{"op":"start"}'.ljust(65536)):
                with self.subTest(source=source, sample=line[:40]), bounded(), \
                        self.sender(source) as (tx, _):
                    tx.process.stdin.write(line)
                    tx.process.stdin.flush()
                    self.stopped(tx)

    def test_forbidden_controls_and_invalid_inputs(self):
        grant = dict(op="grant", lane=1, until=4_200_000)
        invalid = [dict(op=op) for op in ("start", "send", "timeout", "finish", "fault")]
        invalid += [dict(grant, now=0), dict(grant, extra=0), dict(grant, lane=True),
                    dict(grant, until=GRANT), dict(grant, until=4_200_000.0),
                    dict(op="ack", lane=0, frame="ff")]
        for source in FILES:
            for message in invalid:
                with self.subTest(source=source, message=message), bounded(), \
                        self.sender(source) as (tx, _):
                    self.batch(tx.request(op="start"), 0)
                    self.stop(tx, **message)
            with self.subTest(source=source, op="ack", now=0), bounded(), \
                    self.sender(source) as (tx, ack):
                self.batch(tx.request(op="start"), 0)
                self.stop(tx, op="ack", lane=0, frame=ack, now=0)

    def test_accepted_ack_starts_next_batch_then_eof_stops(self):
        for source in FILES:
            with self.subTest(source=source), bounded(), self.sender(source) as (tx, ack):
                tx.process.stdin.write(b'{"op":"start"}'.ljust(65535) + b"\n")
                tx.process.stdin.flush()
                first = tx.read()
                self.batch(first, 0)
                accepted = tx.request(op="ack", lane=0, frame=ack)
                at = accepted["at"]
                self.assertEqual(accepted, dict(op="accepted", at=at, end=BATCH, digest=""))
                self.assertTrue(first["at"] <= at < first["deadline"])
                second = tx.read()
                self.batch(second, 0, BATCH)
                self.assertGreaterEqual(second["at"], at)
                tx.process.stdin.close()
                self.stopped(tx)

    def retry(self, tx, start, first):
        retry = tx.read()
        self.assertGreaterEqual((monotonic_ns() - start) // 1000, first["deadline"])
        self.batch(retry, 1)
        self.assertGreaterEqual(retry["at"], first["deadline"])
        self.assertEqual(retry["deadline"], first["at"] + 2_000_000)

    def test_idle_retry_closes_primary_to_acks_and_grants(self):
        for action in ("ack", "grant"):
            with bounded(), ExitStack() as children:
                waits = {}
                for source in FILES:
                    tx, ack = children.enter_context(self.sender(source))
                    start = monotonic_ns()
                    first = tx.request(op="start")
                    self.batch(first, 0)
                    waits[source] = tx, start, first, ack
                for source, (tx, start, first, ack) in waits.items():
                    with self.subTest(source=source, action=action):
                        self.retry(tx, start, first)
                        if action == "ack":
                            self.stop(tx, op="ack", lane=0, frame=ack)
                        else:
                            self.stop(tx, op="grant", lane=0, until=4_200_000)

    def test_grant_and_partial_line_cannot_control_timeout(self):
        # Start both waits before reading either unsolicited retry.
        with bounded(), ExitStack() as children:
            waits = {}
            for source in FILES:
                tx, _ = children.enter_context(self.sender(source))
                start = monotonic_ns()
                first = tx.request(op="start")
                self.batch(first, 0)
                grant = tx.request(op="grant", lane=1, until=4_200_000)
                at = grant["at"]
                self.assertEqual(grant, dict(op="granted", at=at, lane=1, until=4_200_000))
                self.assertTrue(first["at"] <= at < first["deadline"])
                tx.process.stdin.write(b'{"op":"ack"')
                tx.process.stdin.flush()
                waits[source] = tx, start, first
            for source, args in waits.items():
                with self.subTest(source=source, phase="retry"):
                    self.retry(*args)
            for source, (tx, start, first) in waits.items():
                with self.subTest(source=source, phase="stop"):
                    self.stopped(tx)
                    elapsed = (monotonic_ns() - start) // 1000
                    self.assertGreaterEqual(elapsed, first["at"] + 2_000_000)

    def test_expired_alternate_cannot_be_used_or_renewed(self):
        for source in FILES:
            with self.subTest(source=source, action="retry"), bounded(), \
                    self.sender(source, 1) as (tx, _):
                self.batch(tx.request(op="start"), 0)
                self.stopped(tx)
            with self.subTest(source=source, action="renew"), bounded(), \
                    self.sender(source, 1) as (tx, _):
                self.batch(tx.request(op="start"), 0)
                self.stop(tx, op="grant", lane=1, until=GRANT)
