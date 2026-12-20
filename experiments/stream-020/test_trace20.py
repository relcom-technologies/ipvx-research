"""Memory-only IXB2 group replay with interleaved arrivals on each relay."""
from base64 import b64decode, b64encode
from collections import defaultdict
from hashlib import sha256, shake_256
import hmac
import unittest

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from trace20 import DIGEST, SHORT, LARGE, _plan, trace
from layout import binding
from probe import HEADER, mac
from topology import PAIRS, path, tag


def _lanes(source):
    return [dict(nodes=path(base, 0, source), context=tag("context", base),
                 data=tag("data", base), ack=tag("ack", base),
                 sessions=[tag("session", base, n) for n in range(7)])
            for base in (3, 23)]


def _fixture(source, mode, total=SHORT):
    """Generate all short frames or just the prescribed large samples in memory."""
    lanes = _lanes(source)
    rows = {n: dict(node=n, start_us=0, end_us=20_000_000, ports=[], samples=[])
            for lane in lanes for n in lane["nodes"]}
    groups = rows[source]["groups"] = []
    logs = defaultdict(list)
    omitted = defaultdict(int)
    cut = 327680 if total == SHORT else 499712000
    keep = {0, 499701760, 499712000, 500029440, 500039680, 999997440}

    def skip(route, count, halt):
        for a, b in zip(route, route[1:]):
            omitted[a, b] += count
            if halt and b == 7:
                break

    def emit(kind, first, offset, plain, step, when, halt):
        direction = lane["nodes"][::step]
        key = lane["data" if kind == 1 else "ack"]
        count = min(8, (total-first+1279)//1280)
        nonce = offset.to_bytes(12, "big")
        for hop, (a, b) in enumerate(zip(direction, direction[1:])):
            header = HEADER.pack(b"IXB2", kind, hop, count, lane["context"],
                                 first, offset, 1 + omitted[a, b] + len(logs[a, b]))
            if not hop:
                body = nonce + AESGCM(key).encrypt(nonce, plain, header[:5]+header[6:56])
            raw = mac(b) + mac(a) + b"\x88\xb6" + header + body
            raw += hmac.digest(binding(lanes, index, a, b), raw, "sha256")
            logs[a, b].append(raw)
            at = when + hop
            if b == source:
                at = sent + 19 + 2*((first-start)//10240)
            rows[b]["samples"].append(dict(us=at, raw=b64encode(raw).decode()))
            if halt and b == 7:
                break

    routes = [(0, base) for base in range(0, total if mode == "control" else cut+1, 327680)]
    if mode != "control":
        routes.extend((1, base) for base in range(cut, total, 327680))
    for index, start in routes:
        lane = lanes[index]
        end = min(start+327680, total)
        failed = mode != "control" and index == 0 and start == cut
        begin = 1000 + 5000*len(groups)
        sent = begin + 2560
        first_ack = 0 if failed else sent + 20
        last_ack = 0 if failed else first_ack + 2*((end-1-start)//10240)
        groups.append([index, start, end, begin, sent, first_ack, last_ack])
        positions = range(start, end, 10240)
        if total == LARGE:
            # No skipped batch is partial. Simulate the missing link counters
            # without constructing the object or any of its omitted frames.
            positions = sorted(b for b in keep if start <= b < end)
        cursor = start
        for first in [*positions, end]:
            if first > cursor:
                missing, partial = divmod(first-cursor, 10240)
                assert partial == 0
                skip(lane["nodes"], 8*missing, failed and mode == "prefix7")
                if not failed or mode == "ackgroup":
                    skip(lane["nodes"][::-1], missing, failed)
            if first == end:
                break
            cursor = min(first+10240, end)
            batch = shake_256(bytes(range(16))+first.to_bytes(4, "big")).digest(min(10240, end-first))
            for pos in range(0, len(batch), 1280):
                offset = first + pos
                when = begin + 10*((offset-start)//1280)
                hold = failed and mode == "prefix7" and offset >= start+8960
                emit(1, first, offset, batch[pos:pos+1280], 1, when, hold)
            if not failed or mode == "ackgroup":
                stop = first + len(batch)
                emit(2, first, stop, DIGEST[total] if stop == total else b"", -1, when+7, failed)

    for row in rows.values():
        row["samples"].sort(key=lambda s: s["us"])
    links = {}
    control = [(1, 3, 300), (3, 1, 400)]
    for a, b in PAIRS:
        pairs = ((a, b), (b, a))
        data = logs[a, b], logs[b, a]
        sizes = [sum(map(len, records)) + omitted[pair]*(1418 if records and records[0][18] == 1 else 138)
                 for pair, records in zip(pairs, data)]
        counts = [len(records)+omitted[pair] for pair, records in zip(pairs, data)]
        if any(a in lane["nodes"] and b in lane["nodes"]
               and abs(lane["nodes"].index(a)-lane["nodes"].index(b)) == 1 for lane in lanes):
            # With partial observations only agreement between the two
            # reports can be checked. Use matching placeholders for those.
            tx, rx = [sha256(b"omitted" if omitted[pair] else
                             b"".join(len(r).to_bytes(2, "big")+r for r in records)).hexdigest()
                      for pair, records in zip(pairs, data)]
            rows[a]["ports"].append(dict(peer=b, tx=counts[0], rx=counts[1],
                                         tx_bytes=sizes[0], rx_bytes=sizes[1],
                                         tx_sha256=tx, rx_sha256=rx))
        count = []
        for pair, frames, size in zip(pairs, counts, sizes):
            extra = [length for x, y, length in control if (x, y) == pair]
            count.extend((frames+len(extra), size+sum(extra)))
        links[f"r{a}p{b}"] = count + [0, 0]
    return rows, lanes, dict(source=source, frames=control), dict(links=links), total, mode


class GroupReplay(unittest.TestCase):
    def test_complete_ordered_links_with_interleaved_directions(self):
        for mode, counts in (
            ("control", ((4361, 5547969), (4361, 5547969))),
            ("prefix7", ((5157, 6676697), (5406, 7029779))),
            ("ackgroup", ((6281, 8106689), (6249, 8102273))),
        ):
            for source, (frames, octets) in enumerate(counts, 1):
                with self.subTest(mode=mode, source=source):
                    self.assertEqual(trace(*_fixture(source, mode)), dict(
                        bulk_frames=frames, bulk_octets=octets, samples=frames, direct_bytes=SHORT))

    def test_large_link_plan(self):
        for mode, counts in (
            ("control", ((6152349, 7849024386), (6152349, 7849024386))),
            ("prefix7", ((6153145, 7850153114), (6153394, 7850506196))),
            ("ackgroup", ((6154269, 7851583106), (6154237, 7851578690))),
        ):
            for source, expected in enumerate(counts, 1):
                plan = _plan(_lanes(source), LARGE, mode)
                self.assertEqual(len(plan), 28)
                self.assertEqual(tuple(map(sum, zip(*plan.values()))), expected)

    def test_large_samples_include_both_edges_of_retry(self):
        for mode, counts in (("control", (336, 336)), ("prefix7", (412, 421)),
                             ("ackgroup", (456, 454))):
            for source, samples in enumerate(counts, 1):
                with self.subTest(mode=mode, source=source):
                    fixture = _fixture(source, mode, LARGE)
                    result = trace(*fixture)
                    self.assertEqual((result["samples"], result["direct_bytes"]), (samples, 53760))
                    fixture[0][source]["samples"].pop()
                    with self.assertRaisesRegex(ValueError, "missing ingress"):
                        trace(*fixture)

    def test_sender_barrier_and_link_causality(self):
        fixture = _fixture(1, "prefix7")
        rows = fixture[0]
        first = rows[1]["samples"][0]
        first["us"] = rows[1]["groups"][0][4] - 1
        with self.assertRaisesRegex(ValueError, "sender ACK"):
            trace(*fixture)
        first["us"] = rows[1]["groups"][0][5]+1
        with self.assertRaisesRegex(ValueError, "sender ACK"):
            trace(*fixture)
        first["us"] -= 2
        # Node 7 receives the first DATA before its predecessor.
        rows[7]["samples"][0]["us"] = 1000
        with self.assertRaisesRegex(ValueError, "causal"):
            trace(*fixture)
        rows[7]["samples"][0]["us"] = 1002
        # The first returning ACK now predates the eighth DATA at node 2.
        first_reply = next(s for s in rows[22]["samples"] if s["us"] == 1077)
        first_reply["us"] = 1075
        with self.assertRaisesRegex(ValueError, "causal"):
            trace(*fixture)

    def test_evidence_and_counters(self):
        fixture = _fixture(2, "ackgroup")
        rows, _, _, report = fixture[:4]
        samples = rows[7]["samples"]
        removed = samples.pop()
        with self.assertRaisesRegex(ValueError, "missing ingress"):
            trace(*fixture)
        samples.append(removed)
        samples.append(removed)
        with self.assertRaisesRegex(ValueError, "extra sample"):
            trace(*fixture)
        samples.pop()
        report["links"]["r1p3"][1] += 1
        with self.assertRaisesRegex(ValueError, "kernel counters"):
            trace(*fixture)
        report["links"]["r1p3"][1] -= 1
        rows[7]["ports"][0]["tx_bytes"] += 1
        with self.assertRaisesRegex(ValueError, "directed link mismatch"):
            trace(*fixture)
        rows[7]["ports"][0]["tx_bytes"] -= 1
        rows[7]["samples"] = [removed] * 1025
        with self.assertRaisesRegex(ValueError, "sample count"):
            trace(*fixture)

    def test_idle_traffic_and_authenticated_frame(self):
        fixture = _fixture(1, "control")
        rows = fixture[0]
        sample = rows[3]["samples"][0]
        rows[23]["samples"].append(sample)
        with self.assertRaisesRegex(ValueError, "extra sample"):
            trace(*fixture)
        rows[23]["samples"].clear()
        frame = bytearray(b64decode(sample["raw"]))
        frame[-1] ^= 1
        sample["raw"] = b64encode(frame).decode()
        with self.assertRaisesRegex(ValueError, "link HMAC"):
            trace(*fixture)


if __name__ == "__main__":
    unittest.main()
