"""STREAM-008 final-ACK retention across the two framed endpoints and C relays."""
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from check_frames import Trace, audit
from exercise import exchange
from fixture import BATCH, CHUNK, FILES, GRANT, TOTAL, fixtures, payload
from peer import DATA, Direction
from support import PortTest


SEND = 5_000
ACK = SEND + 1
SWITCH = SEND + 5_000_000
SENDER_LIMIT = SEND + 7_000_000
RECEIVER_LIMIT = ACK + 7_000_000
RENEW = 3_000_000
UNTIL = 7_500_000


class Retention(PortTest):
    def final_ack(self, pair, lane, now, frames):
        reply = pair.rx.request(op="data", lane=lane, now=now, frames=frames)
        self.assertEqual(len(frames), 1)
        ack = reply.pop("ack")
        self.assertEqual(reply, dict(p=TOTAL, f=TOTAL, matches=lane))
        return pair.route(lane, 1, now, ack)

    def primary(self, pair):
        self.advance(pair, 4)
        return self.final_ack(pair, 0, ACK, pair.send(0, SEND))

    def retry(self, pair, until=UNTIL):
        self.primary(pair)  # Lose the first final ACK after the last relay.
        pair.renew(RENEW, until)
        self.assertEqual(pair.tx.request(op="timeout", now=SWITCH), {"lane": 1})
        return pair.send(1, SWITCH)

    def replay(self, pair, source, label, until, response, *, retry_byte=None):
        # Check the final digest even when the sender is already too late
        # to accept it. DATA crosses all seven edges before the delayed read.
        trace = Trace(pair.capture, source, label)
        data, digest = payload(source), bytes.fromhex(FILES[source][1])
        for i in range(4):
            first, at = i*BATCH, (i+1)*1000
            for pos in range(first, first+BATCH, CHUNK):
                trace.group(0, 0, at, first, pos, data[pos:pos+CHUNK])
            trace.group(0, 1, at+1, first, first+BATCH, b"")
        trace.group(0, 0, SEND, TOTAL-1, TOTAL-1, data[-1:])
        trace.group(0, 1, ACK, TOTAL-1, TOTAL, digest)
        trace.deadlines[1] = until
        trace.group(1, 0, SWITCH, TOTAL-1, TOTAL-1, data[-1:] if retry_byte is None else retry_byte)
        if response is not None:
            trace.group(1, 1, response, TOTAL-1, TOTAL, digest)
        self.assertFalse(trace.raw.read(1))
        self.assertEqual((pair.rx_dir/"received").read_bytes(), data)

    def test_final_retry_deadlines(self):
        early = SEND + 6_500_000
        for source in FILES:
            for until, now in ((UNTIL, ACK+6_000_000), (UNTIL, early),
                               (UNTIL, SENDER_LIMIT-1), (UNTIL, SENDER_LIMIT),
                               (UNTIL, RECEIVER_LIMIT), (early, early-1), (early, early)):
                label = os.urandom(16)
                with self.subTest(source=source, until=until, now=now), \
                        self.pair(source, label, receive7=True) as pair:
                    frames = self.retry(pair, until)
                    if now >= min(until, RECEIVER_LIMIT):
                        self.stop(pair.rx, op="data", lane=1, now=now, frames=frames)
                        self.replay(pair, source, label, until, None)
                        continue
                    ack = self.final_ack(pair, 1, now, frames)
                    if now >= SENDER_LIMIT:
                        self.stop(pair.tx, op="ack", lane=1, now=now, frame=ack)
                    else:
                        result = pair.tx.request(op="ack", lane=1, now=now, frame=ack)
                        self.assertEqual(result, dict(end=TOTAL, digest=FILES[source][1]))
                        pair.tx.finish(now)
                    pair.rx.finish(now)
                    self.replay(pair, source, label, until, now)

    def test_finish_requires_retention_or_alternate_completion(self):
        for source in FILES:
            for limit in (GRANT, RECEIVER_LIMIT):
                for now in (limit-1, limit, limit+1):
                    with self.subTest(source=source, limit=limit, now=now), \
                            self.pair(source, receive7=True) as pair:
                        ack = self.primary(pair)
                        result = pair.tx.request(op="ack", lane=0, now=ACK, frame=ack)
                        self.assertEqual(result, dict(end=TOTAL, digest=FILES[source][1]))
                        pair.tx.finish(ACK)
                        if limit == RECEIVER_LIMIT:
                            grant = pair.rx.request(op="grant", lane=1, now=RENEW, until=UNTIL)
                            self.assertEqual(grant, {"granted": True})
                        if now < limit:
                            self.stop(pair.rx, op="finish", now=now)
                        else:
                            pair.rx.finish(now)
                            self.assertEqual((pair.rx_dir/"received").read_bytes(), payload(source))

    def test_closed_receiver_rejects_grants(self):
        for source in FILES:
            with self.subTest(source=source, closed="alternate expired"), \
                    self.pair(source, receive7=True) as pair:
                self.primary(pair)
                # Keep lane 0 live to isolate retention from its own grant check.
                self.assertEqual(pair.rx.request(op="grant", lane=0, now=RENEW, until=UNTIL),
                                 {"granted": True})
                self.stop(pair.rx, op="grant", lane=0, now=GRANT, until=8_000_000)
            with self.subTest(source=source, closed="retention elapsed"), \
                    self.pair(source, receive7=True) as pair:
                self.primary(pair)
                pair.renew(RENEW, UNTIL)
                self.stop(pair.rx, op="grant", lane=1, now=RECEIVER_LIMIT, until=9_000_000)
            with self.subTest(source=source, closed="alternate complete"), \
                    self.pair(source, receive7=True) as pair:
                frames = self.retry(pair)
                self.final_ack(pair, 1, SWITCH+1, frames)
                self.stop(pair.rx, op="grant", lane=1, now=SWITCH+1, until=9_000_000)

    def test_expired_alternate_cannot_reopen(self):
        for source in FILES:
            with self.subTest(source=source), self.pair(source, receive7=True) as pair:
                self.primary(pair)
                self.stop(pair.rx, op="grant", lane=1, now=GRANT, until=UNTIL)

    def test_authenticated_retry_must_match_sealed_byte(self):
        for source in FILES:
            label = os.urandom(16)
            with self.subTest(source=source), self.pair(source, label, receive7=True) as pair:
                self.primary(pair)
                pair.renew(RENEW, UNTIL)
                self.assertEqual(pair.tx.request(op="timeout", now=SWITCH), {"lane": 1})
                # Construct a valid first alternate record with only its file byte changed.
                paths, keys = fixtures(source, label)
                lane = paths[1]
                edge = Direction(*lane["nodes"][:2], DATA, 0, lane["context"],
                                 lane["forward"][0], AESGCM(keys[1]["data"]))
                changed = bytes([payload(source)[-1] ^ 1])
                raw = edge.seal(TOTAL, TOTAL-1, TOTAL-1, changed)
                frame = pair.route(1, 0, SWITCH, raw.hex())
                self.stop(pair.rx, op="data", lane=1, now=SWITCH+1, frames=[frame])
                self.replay(pair, source, label, UNTIL, None, retry_byte=changed)

    def test_incomplete_or_unverified_file_cannot_finish(self):
        for source in FILES:
            with self.subTest(source=source, fault="partial retry"), \
                    self.pair(source, receive7=True) as pair:
                frames = pair.send(0, SEND)
                self.assertEqual(pair.deliver(0, SEND, frames[:-1]),
                                 dict(p=7*CHUNK, f=7*CHUNK, matches=0, ack=""))
                at = SEND+1_000_000
                self.assertEqual(pair.tx.request(op="timeout", now=at), {"lane": 1})
                retry = pair.send(1, at)
                self.assertEqual(pair.deliver(1, at, retry[:1]),
                                 dict(p=CHUNK, f=7*CHUNK, matches=1, ack=""))
                self.stop(pair.rx, op="finish", now=RECEIVER_LIMIT)
            with self.subTest(source=source, fault="digest"), \
                    self.pair(source, wrong_digest=True, receive7=True) as pair:
                self.advance(pair, 4)
                self.stop(pair.rx, op="data", lane=0, now=ACK, frames=pair.send(0, SEND))

    def test_prefix_recovery_finishes_on_alternate(self):
        for source in FILES:
            label = os.urandom(16)
            with self.subTest(source=source), self.pair(source, label, receive7=True) as pair:
                self.assertEqual(exchange(pair, source, "prefix7"), (5, 7*CHUNK))
                self.assertEqual(audit(pair.capture, source, "prefix7", label)["sha256"], FILES[source][1])
                self.assertEqual((pair.rx_dir/"received").read_bytes(), payload(source))
