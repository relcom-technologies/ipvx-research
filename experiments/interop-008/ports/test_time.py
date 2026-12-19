"""Check both port implementations against the exclusive STREAM-003 deadlines."""
from support import PortTest
from fixture import BATCH, FILES, GRANT, TOTAL


START = 5_000
# Completed groups, first wait, absolute retry limit in microseconds.
WINDOWS = ((0, 1_000_000, 2_000_000), (4, 5_000_000, 7_000_000))


class PortTime(PortTest):
    def receipt(self, pair, lane, at):
        response = pair.deliver(lane, at, pair.send(lane, at))
        return pair.route(lane, 1, at+1, response["ack"])

    def renew_primary(self, pair):
        for peer in (pair.tx, pair.rx):
            answer = peer.request(op="grant", lane=0, now=2_000_000, until=6_000_000)
            self.assertEqual(answer, {"granted": True})
        pair.transit.renew(0, 2_000_000, 6_000_000)

    def test_primary_ack_last_tick_and_deadline(self):
        for source in FILES:
            for count, wait, _ in WINDOWS:
                for late in (False, True):
                    with self.subTest(source=source, count=count, late=late), self.pair(source) as pair:
                        self.advance(pair, count)
                        ack = self.receipt(pair, 0, START)
                        if count:
                            # Keep lane 0 live so a refusal can only be due to the wait.
                            self.renew_primary(pair)
                        limit = START + wait
                        if late:
                            self.stop(pair.tx, op="ack", lane=0, now=limit, frame=ack)
                        else:
                            reply = pair.tx.request(op="ack", lane=0, now=limit-1, frame=ack)
                            self.assertEqual(reply, dict(end=TOTAL if count else BATCH,
                                                         digest=FILES[source][1] if count else ""))

    def test_timeout_and_retry_deadlines(self):
        for source in FILES:
            for count, wait, limit in WINDOWS:
                for edge in ("early", "switch", "send", "ack", "last"):
                    with self.subTest(source=source, count=count, edge=edge), self.pair(source) as pair:
                        self.advance(pair, count)
                        pair.send(0, START)
                        if count:
                            # Only the alternate remains authorized beyond the final wait.
                            pair.renew(3_000_000, 7_500_000)
                        stop = START + limit
                        if edge in ("early", "switch"):
                            now = START + wait - 1 if edge == "early" else stop
                            self.stop(pair.tx, op="timeout", now=now)
                            continue
                        # Delaying the switch must never shift the original deadline.
                        switch = START + wait + 100
                        self.assertEqual(pair.tx.request(op="timeout", now=switch), {"lane": 1})
                        if edge == "send":
                            self.stop(pair.tx, op="send", now=stop)
                            continue
                        ack = self.receipt(pair, 1, switch+100)
                        if edge == "ack":
                            self.stop(pair.tx, op="ack", lane=1, now=stop, frame=ack)
                        else:
                            reply = pair.tx.request(op="ack", lane=1, now=stop-1, frame=ack)
                            self.assertEqual(reply, dict(end=TOTAL if count else BATCH,
                                                         digest=FILES[source][1] if count else ""))

    def test_second_timeout_is_terminal(self):
        for source in FILES:
            with self.subTest(source=source), self.pair(source) as pair:
                pair.send(0, START)
                now = START + 1_000_000
                self.assertEqual(pair.tx.request(op="timeout", now=now), {"lane": 1})
                pair.send(1, now)
                self.stop(pair.tx, op="timeout", now=now+1_000_000)

    def test_final_ack_linger_with_live_alternate(self):
        for source in FILES:
            for late in (False, True):
                with self.subTest(source=source, late=late), self.pair(source) as pair:
                    self.advance(pair, 4)
                    self.receipt(pair, 0, START)  # Drop the ACK issued at START + 1.
                    pair.renew(3_000_000, 7_500_000)
                    retry = START + 5_000_000
                    self.assertEqual(pair.tx.request(op="timeout", now=retry), {"lane": 1})
                    frames = pair.send(1, retry)
                    now = START + 6_000_000
                    if late:
                        self.stop(pair.rx, op="data", lane=1, now=now+1, frames=frames)
                    else:
                        report = pair.rx.request(op="data", lane=1, now=now, frames=frames)
                        self.assertEqual(report["matches"], 1)
                        ack = pair.route(1, 1, now, report["ack"])
                        reply = pair.tx.request(op="ack", lane=1, now=now, frame=ack)
                        self.assertEqual(reply, dict(end=TOTAL, digest=FILES[source][1]))
                        pair.rx.finish(now)
                        pair.tx.finish(now)

    def test_expired_ports_and_control_clock(self):
        for source in FILES:
            with self.subTest(source=source, event="data"), self.pair(source) as pair:
                frames = pair.send(0, GRANT-1)
                self.stop(pair.rx, op="data", lane=0, frames=frames, now=GRANT)
            with self.subTest(source=source, event="ack"), self.pair(source) as pair:
                ack = self.receipt(pair, 0, GRANT-2)
                self.stop(pair.tx, op="ack", lane=0, frame=ack, now=GRANT)
            for now in (1_999_999, 6_000_000):
                with self.subTest(source=source, grant_time=now), self.pair(source) as pair:
                    pair.renew()
                    for peer in (pair.tx, pair.rx):
                        self.stop(peer, op="grant", lane=1, now=now, until=6_100_000)

    def test_renewal_preserves_sequences(self):
        for source in FILES:
            with self.subTest(source=source), self.pair(source) as pair:
                self.advance(pair, 1)
                self.renew_primary(pair)
                # The original grant has expired. Inspect the first edge of each
                # direction so a synchronized reset at all peers cannot pass.
                data = pair.tx.request(op="send", now=GRANT)
                self.assertEqual(data["lane"], 0)
                self.assertEqual(int.from_bytes(bytes.fromhex(data["frames"][0])[70:78], "big"), 9)
                frames = [pair.route(0, 0, GRANT, frame) for frame in data["frames"]]
                ack = pair.deliver(0, GRANT, frames)["ack"]
                self.assertEqual(int.from_bytes(bytes.fromhex(ack)[70:78], "big"), 2)
                frame = pair.route(0, 1, GRANT+1, ack)
                reply = pair.tx.request(op="ack", lane=0, now=GRANT+1, frame=frame)
                self.assertEqual(reply, dict(end=2*BATCH, digest=""))
