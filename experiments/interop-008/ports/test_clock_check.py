"""Replay the clock run and mutate copies of its event, ingress and link evidence."""
from copy import deepcopy
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import unittest
from unittest.mock import patch

import check_clock
import check_outage
from fixture import GRANT, PACKET, PCAP


HERE = Path(__file__).resolve().parent
CLOCK = HERE/"clock"


def substitute(name, value):
    original = Path.open

    def read(path, mode):
        if path == CLOCK/name:
            return BytesIO(json.dumps(value).encode())
        return original(path, mode)

    return patch.object(Path, "open", read)


def headers(raw):
    cursor = len(PCAP)
    while cursor < len(raw):
        sec, usec, size, _ = PACKET.unpack_from(raw, cursor)
        yield cursor, sec*1_000_000+usec, size
        cursor += PACKET.size+size


class ClockCheck(unittest.TestCase):
    def setUp(self):
        self.rows = json.loads((CLOCK/"results.json").read_bytes())

    def cases(self):
        for row in self.rows:
            source, fault = row["sender"], row["fault"]
            raw = (CLOCK/f"{source}-{fault}.pcap").read_bytes()
            yield raw, (source, fault, bytes.fromhex(row["label"])), row["timing"]

    def test_recorded_clocks_and_distinct_profiles(self):
        self.assertEqual(check_clock.check(CLOCK), 1190)
        self.assertEqual(check_clock.check_links(CLOCK), (1190, 1_446_662))
        with self.assertRaises(ValueError):
            check_clock.check(HERE/"outage")
        with self.assertRaises(ValueError):
            check_outage.check(CLOCK)
        for raw, args, timing in self.cases():
            trace = check_clock.audit(raw, *args, timing)
            self.assertEqual(trace["pcap_sha256"], sha256(raw).hexdigest())

    def test_supervisor_reports(self):
        self.rows[0]["outage"]["input_sha256"] = self.rows[1]["outage"]["input_sha256"]
        with substitute("results.json", self.rows), self.assertRaises(ValueError):
            check_clock.check(CLOCK)
        report = json.loads((CLOCK/"links.json").read_bytes())
        with substitute("links.json", {**report, "schema": "INTEROP-008/outage/1"}), \
                self.assertRaisesRegex(ValueError, "link schema"):
            check_clock.check_links(CLOCK)
        report["trials"][0]["elapsed_us"] = self.rows[0]["timing"]["finished"]-1
        with substitute("links.json", report), self.assertRaisesRegex(ValueError, "observer"):
            check_clock.check_links(CLOCK)

    def test_event_fields_and_types(self):
        for raw, args, timing in self.cases():
            events = timing["events"]
            for bad in (dict(timing, extra=0), dict(timing, stopped=True),
                        dict(timing, finished=float(timing["finished"])),
                        dict(timing, events=events[:-1]), dict(timing, events=events+[events[-1]]),
                        dict(timing, events=events[::-1])):
                with self.assertRaises(ValueError):
                    check_clock.audit(raw, *args, bad)
            for i, key, value in ((0, "lane", False), (0, "first", 0.0), (0, "extra", 1),
                                  (0, "seen", events[0]["at"]-1), (0, "at", -1),
                                  (-1, "seen", events[-1]["at"]+150_001), (1, "end", 0),
                                  (1, "digest", None), (-1, "digest", ""), (1, "op", "batch")):
                bad = deepcopy(timing)
                bad["events"][i][key] = value
                with self.subTest(case=args[:2], key=key), self.assertRaises(ValueError):
                    check_clock.audit(raw, *args, bad)

    def test_retry_and_ack_deadlines(self):
        for raw, args, timing in self.cases():
            events = timing["events"]
            failed, retry = (4, 5) if args[1] == "prefix7" else (8, 10)
            for i, key, value in ((failed, "deadline", events[failed]["deadline"]+1),
                                  (retry, "at", events[failed]["deadline"]-1),
                                  (retry, "at", events[retry]["deadline"]),
                                  (retry, "deadline", events[retry]["deadline"]+1),
                                  (retry, "first", 0), (retry, "lane", 0),
                                  (retry+1, "at", events[retry]["deadline"])):
                bad = deepcopy(timing)
                bad["events"][i][key] = value
                with self.subTest(case=args[:2], event=i, key=key), self.assertRaises(ValueError):
                    check_clock.audit(raw, *args, bad)
            for stop in (events[failed]["seen"], events[retry]["seen"]):
                with self.assertRaises(ValueError):
                    check_clock.audit(raw, *args, dict(timing, stopped=stop))
            for finish in (events[-1]["seen"]-1, 10_000_001):
                with self.assertRaises(ValueError):
                    check_clock.audit(raw, *args, dict(timing, finished=finish))

    def test_last_valid_sender_tick_and_first_invalid_tick(self):
        # Delay acknowledgement processing without changing the ingress stamps
        # or pipe delay. Exercise the deadline and grant as distinct bounds.
        for raw, args, timing in self.cases():
            events = timing["events"]
            if args[1] == "prefix7":
                index, limit = 6, events[5]["deadline"]
            else:
                index, limit = 11, 6_700_000
            for tick in (limit-1, limit):
                shifted = deepcopy(timing)
                delay = tick-events[index]["at"]
                for event in shifted["events"][index:]:
                    event["at"] += delay
                    event["seen"] += delay
                    if "deadline" in event:
                        event["deadline"] += delay
                shifted["finished"] += delay
                if tick == limit:
                    with self.assertRaisesRegex(ValueError, "late ACK"):
                        check_clock.windows(*args[:2], shifted)
                else:
                    check_clock.windows(*args[:2], shifted)

    def test_only_final_renews_a_live_alternate(self):
        for raw, args, timing in self.cases():
            for renewed in (2_499_999, GRANT, timing["stopped"], timing["events"][-1]["seen"]):
                with self.assertRaises(ValueError):
                    check_clock.audit(raw, *args, dict(timing, renewed=renewed))
            if args[1] == "final":
                with self.assertRaises(ValueError):
                    check_clock.audit(raw, *args, dict(timing, renewed=None))
                for key, value in (("lane", 0), ("until", 6_700_001), ("at", GRANT),
                                   ("at", 2_199_999), ("seen", timing["renewed"])):
                    bad = deepcopy(timing)
                    bad["events"][9][key] = value
                    with self.assertRaises(ValueError):
                        check_clock.audit(raw, *args, bad)

    def test_ingress_order_and_causal_bounds(self):
        for raw, args, timing in self.cases():
            packets = list(headers(raw))
            events = timing["events"]
            # First complete batch comprises eight DATA records and one ACK.
            for i, at in ((0, events[0]["seen"]), (1, packets[0][1]-1),
                          (62, events[1]["seen"]), (-1, events[-1]["seen"])):
                pos, _, size = packets[i]
                bad = bytearray(raw)
                PACKET.pack_into(bad, pos, *divmod(at, 1_000_000), size, size)
                with self.assertRaisesRegex(ValueError, "ingress time"):
                    check_clock.audit(bad, *args, timing)
            # Keep the ACK's receipt time. Move sender acceptance to before the
            # first ingress, despite allowing the largest feasible clock offset.
            bad = deepcopy(timing)
            bad["events"][-1]["at"] = events[-2]["at"]
            with self.assertRaises(ValueError):
                check_clock.audit(raw, *args, bad)
            bad = bytearray(raw)
            PACKET.pack_into(bad, len(PCAP), 0, 1_000_000, packets[0][2], packets[0][2])
            with self.assertRaisesRegex(ValueError, "PCAP packet"):
                check_clock.audit(bad, *args, timing)
            bad = bytearray(raw)
            bad[-1] ^= 1
            with self.assertRaisesRegex(ValueError, "link authenticator"):
                check_clock.audit(bad, *args, timing)
