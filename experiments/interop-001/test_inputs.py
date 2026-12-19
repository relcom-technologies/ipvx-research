from base64 import b64decode
from collections import Counter
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from struct import unpack_from
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile, ZIP_STORED

from export_inputs import (BOOT, BOOT_DIGEST, CLIENT, CLIENT_DIGEST, DIGEST, EXTRA, EXTRA_DIGEST,
                           LINK, LINK_DIGEST, PORT, PORT_DIGEST, RECOVERY, RECOVERY_DIGEST,
                           SENDER, SENDER_DIGEST, TRANSIT, TRANSIT_DIGEST, package, write_new)
from kit import ROOT, encode, materials, unique


class PublicInputs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = encode(materials()[0])
        cls.sha = "a"*40

    @staticmethod
    def read(name):
        return (ROOT/name).read_bytes()

    def check_bulk_inputs(self, z, schedules):
        root = "experiments/stream-002/"
        folder = root+"evidence/"
        raw = z.read(folder+"inputs.json")
        self.assertEqual(sha256(raw).hexdigest(),
                         "7245eff5b069a27e92808b10057324ff26687b71a6b298c949c2eab99be8fe79")
        bulk = json.loads(raw, object_pairs_hook=unique)
        self.assertEqual(set(bulk), {"schema", "fixture", "fixture_sha256", "trials"})
        self.assertEqual(bulk["schema"], "STREAM-002/replay/1")
        self.assertEqual(bulk["fixture"], "experiments/route-003/evidence/inputs.json")
        self.assertEqual(bulk["fixture_sha256"], sha256(schedules).hexdigest())
        expected = {(1, 40961): 290, (2, 40961): 298,
                    (1, 1000000000): 234, (2, 1000000000): 242}
        nodes = set("1 2 3 4 7 13 19 22 23 24 27 33 39 42".split())
        captures = set()
        for trial in bulk["trials"]:
            self.assertEqual(set(trial), {"capture", "sha256", "source", "total", "anchor_us",
                                          "receiver", "observed_us", "opens", "renewals",
                                          "kill_confirmed_us", "samples"})
            source, total = trial["source"], trial["total"]
            self.assertIn((source, total), expected)
            self.assertEqual(trial["capture"], f"{'ab'[source-1]}-{total}/control.pcap")
            name = folder+trial["capture"]
            self.assertEqual(sha256(z.read(name)).hexdigest(), trial["sha256"])
            captures.add(name)
            self.assertEqual([o["index"] for o in trial["opens"]], [0, 1])
            for entry in trial["opens"]:
                self.assertEqual(set(entry), {"index", "picked_us", "return_us"})
            for entry in trial["renewals"]:
                self.assertEqual(set(entry), {"index", "start_us", "end_us"})
            count = 320+14*len(trial["renewals"])
            self.assertEqual(len(trial["observed_us"]), count)
            self.assertEqual(len(trial["receiver"]), count)
            self.assertEqual(set(trial["samples"]), nodes)
            samples = [s for rows in trial["samples"].values() for s in rows]
            self.assertEqual(len(samples), expected.pop((source, total)))
            for sample in samples:
                self.assertEqual(set(sample), {"us", "raw"})
        self.assertFalse(expected)
        self.assertEqual({name for name in z.namelist() if name.startswith(root)},
                         captures | {root+"README.md", folder+"inputs.json"})
        return captures

    def check_recovery_inputs(self, z, schedules, *, ixo3=False):
        if ixo3:
            root, guide = "experiments/stream-007/", "replay.md"
            schema = "STREAM-007/replay/1"
            digest = "fe8ada768afe01ba2c248fcb6554511a252601a2b23308c012f53ad58b3cd1b2"
            cases = [(40961, "prefix7"), (40961, "final"), (1000000000, "prefix7")]
            matrix = [(n, total, mode) for total, mode in cases for n in (1, 2)]
            counts = [318, 319, 277, 276, 262, 263]
            for name in ("START.md", "start-ru.md"):
                notes = z.read(name).decode()
                self.assertIn(f"({root}{guide})", notes)
                self.assertIn(f"({root}evidence/inputs.json)", notes)
            self.assertIn(b"STREAM-007 (unscored)", z.read("evidence.md"))
        else:
            root, guide = "experiments/stream-003/", "README.md"
            schema = "STREAM-003/replay/1"
            digest = "cbe0bb9a1bdbec600f28aee10d80074cba7dd0ec78a8f4984b4880440c5e240b"
            modes = ("prefix1", "prefix4", "prefix7", "ack", "final")
            matrix = [(n, 40961, m) for m in modes for n in (1, 2)]
            matrix += [(1, 1000000000, "prefix7"), (2, 1000000000, "final")]
            counts = [294, 301, 306, 310, 318, 319, 326, 325, 277, 276, 262, 227]
        folder = root+"evidence/"
        raw = z.read(folder+"inputs.json")
        # Pin the complete index, including every individual capture digest.
        self.assertEqual(sha256(raw).hexdigest(), digest)
        data = json.loads(raw, object_pairs_hook=unique)
        self.assertEqual(set(data), {"schema", "fixture", "fixture_sha256", "trials"})
        self.assertEqual(data["schema"], schema)
        self.assertEqual(data["fixture"], "experiments/route-003/evidence/inputs.json")
        self.assertEqual(data["fixture_sha256"], sha256(schedules).hexdigest())
        nodes = set("1 2 3 4 7 13 19 22 23 24 27 33 39 42".split())
        captures = set()
        for item, args, count in zip(data["trials"], matrix, counts, strict=True):
            source, total, mode = args
            self.assertEqual(set(item), {"capture", "sha256", "source", "total", "mode", "anchor_us",
                                        "receiver", "observed_us", "opens", "renewals", "sender_us",
                                        "kill_confirmed_us", "samples"})
            self.assertEqual((item["source"], item["total"], item["mode"]), args)
            self.assertEqual(item["capture"], f"{'ab'[source-1]}-{total}-{mode}/control.pcap")
            capture = folder+item["capture"]
            captures.add(capture)
            self.assertEqual(sha256(z.read(capture)).hexdigest(), item["sha256"])
            self.assertEqual(len(item["receiver"]), 320+14*len(item["renewals"]))
            self.assertEqual(len(item["receiver"]), len(item["observed_us"]))
            self.assertEqual([o["index"] for o in item["opens"]], [0, 1])
            for entry in item["opens"]:
                self.assertEqual(set(entry), {"index", "picked_us", "return_us"})
            for entry in item["renewals"]:
                self.assertEqual(set(entry), {"index", "start_us", "end_us"})
            sender = item["sender_us"]
            self.assertEqual(set(sender), {"attempt", "retry", "recovered"})
            self.assertTrue(sender["attempt"] <= item["kill_confirmed_us"] <= sender["retry"])
            self.assertGreaterEqual(sender["retry"]-sender["attempt"],
                                    5000000 if mode == "final" else 1000000)
            self.assertLessEqual(sender["retry"], sender["recovered"])
            self.assertLess(sender["recovered"]-sender["attempt"],
                            7000000 if mode == "final" else 2000000)
            self.assertEqual(set(item["samples"]), nodes)
            frames = [r for samples in item["samples"].values() for r in samples]
            self.assertEqual(len(frames), count)
            self.assertTrue(all(set(r) == {"us", "raw"} for r in frames))
        self.assertEqual({name for name in z.namelist() if name.startswith(root)},
                         captures | {root+guide, folder+"inputs.json"})
        if ixo3:
            instructions = z.read(root+guide).decode()
            for name in captures | {folder+"inputs.json"}:
                self.assertIn(f"({name.removeprefix(root)})", instructions)
        return captures

    def check_notice_group(self, raw, schedules, source, active=None):
        data = json.loads(raw, object_pairs_hook=unique)
        self.assertEqual(raw, (json.dumps(data, sort_keys=True, separators=(",", ":"))+"\n").encode())
        keys = {"schema", "source", "total", "fixture", "fixture_sha256", "paths", "public", "trials"}
        if active is not None:
            keys.add("active")
            self.assertEqual(data["active"], active)
        self.assertEqual(set(data), keys)
        self.assertEqual(data["schema"], "STREAM-004/replay/1" if active is None else "STREAM-005/replay/1")
        self.assertEqual((data["source"], data["total"]), (source, 40961))
        self.assertEqual(data["fixture"], "experiments/route-003/evidence/inputs.json")
        self.assertEqual(data["fixture_sha256"], sha256(schedules).hexdigest())
        self.assertEqual(data["public"], "843214900fcfa7000de49a10a7f6e359830969cc3b45256afe6b5151032ddd5e")
        forward = [[1, 3, 4, 7, 13, 19, 22, 2], [1, 23, 24, 27, 33, 39, 42, 2]]
        self.assertEqual(data["paths"], forward if source == 1 else [p[::-1] for p in forward])
        return data

    def check_notice_trial(self, z, folder, data, item, lane, hold, mode, loss=None):
        source = data["source"]
        keys = {"capture", "sha256", "active", "hold", "initial", "anchor_us", "observed_us",
                "receiver", "opens", "renewals", "issued_us", "ready_us", "deadline_us",
                "calls", "installed_us", "samples"}
        case = f"{'ab'[source-1]}-{lane}-{hold}-{mode}"
        if loss:
            keys.update(("loss", "queued_us", "settled_us"))
            self.assertEqual(item["loss"], loss)
            case += "-"+loss
        self.assertEqual(set(item), keys)
        self.assertEqual((item["active"], item["hold"]), (lane, hold))
        self.assertEqual(item["capture"], case+"/control.pcap")
        capture = folder+item["capture"]
        self.assertEqual(sha256(z.read(capture)).hexdigest(), item["sha256"])
        initial = bytes.fromhex(item["initial"])
        self.assertEqual((len(initial), initial[:4], initial[116]), (415, b"IXR4", source))
        self.assertEqual(int.from_bytes(initial[181:189], "big"), 1)
        self.assertEqual(len(item["receiver"]), 348)
        self.assertEqual(len(item["observed_us"]), 348)
        for key, fields in (("opens", {"index", "picked_us", "return_us"}),
                            ("renewals", {"index", "start_us", "end_us"})):
            self.assertEqual([row["index"] for row in item[key]], [0, 1])
            for row in item[key]:
                self.assertEqual(set(row), fields)
        self.check_notice_clocks(item, data["paths"], lane, loss)
        self.check_notice_hops(item, data["paths"], lane, loss, initial)
        return capture

    def check_notice_clocks(self, item, paths, lane, loss):
        holder = (7, 27)[lane]
        nodes = {str(n) for path in paths for n in path}
        expected = nodes-{str(holder)} if loss == "both" else nodes
        self.assertEqual(set(item["installed_us"]), expected)
        self.assertEqual(set(item["samples"]), nodes)
        self.assertLessEqual(item["issued_us"], item["ready_us"])
        observed, queue_ops = set(), []
        for n, cmd, before, reply, after in item["calls"]:
            self.assertTrue(set(cmd) <= {"Op", "First", "Kind", "Lane"})
            self.assertTrue(before <= reply <= after < item["deadline_us"])
            op = cmd["Op"]
            if loss and op in ("hold", "collect"):
                self.assertEqual(n, holder)
                queue_ops.append(op)
                queued = item["queued_us"]
                if op == "collect":
                    self.assertLessEqual(item["settled_us"], before)
                if op == "hold":
                    self.assertTrue(before <= queued <= reply <= item["issued_us"])
                elif loss == "both":
                    self.assertGreaterEqual(item["settled_us"], queued+250000)
                else:
                    # Installation can precede the controller's request to collect.
                    us = item["installed_us"][str(holder)]
                    self.assertTrue(item["ready_us"] <= us <= item["settled_us"] and us < queued+250000)
                    observed.add(str(holder))
            if op in ("update", "install", "omit", "back") and str(n) not in observed:
                observed.add(str(n))
                us = item["installed_us"][str(n)]
                self.assertTrue(item["ready_us"] <= before <= us <= reply)
        self.assertEqual(queue_ops, ["hold", "collect"] if loss else [])
        self.assertEqual(observed, expected)

    def check_notice_hops(self, item, paths, lane, loss, initial):
        routes = paths
        if loss:
            active = paths[lane]
            index = active.index((7, 27)[lane])
            # The first copy stops one hop short. The echo reaches the first
            # suppressor unless the destination-side neighbour also omits it.
            end = index+1 if loss == "both" else index-1
            routes = [active[:index], paths[1-lane], active[end:][::-1]]
        expected = [(a, b) for route in routes for a, b in zip(route, route[1:])]
        hops, notices = [], set()
        for node, rows in item["samples"].items():
            for sample in rows:
                self.assertEqual(set(sample), {"us", "raw"})
                raw = b64decode(sample["raw"], validate=True)
                if raw[14:18] != b"IXR4":
                    continue
                self.assertEqual(len(raw), 14+415+32)
                self.assertEqual(raw[5], int(node))
                self.assertEqual(raw[14:195], initial[:181])
                self.assertEqual(int.from_bytes(raw[195:203], "big"), 2)
                hops.append((raw[11], raw[5]))
                notices.add(raw[14:-32])
        self.assertEqual(len(hops), 12 if loss == "both" else 14)
        self.assertCountEqual(hops, expected)
        self.assertEqual(len(notices), 1)

    def check_withdrawal_inputs(self, z, schedules):
        root = "experiments/stream-004/"
        folder = root+"evidence/"
        inputs, captures = {root+"README.md"}, set()
        matrix = [(i, h, m) for i in (0, 1) for h in ("data", "ack") for m in ("keep", "data", "ack")]
        for source, who in enumerate("ab", 1):
            filename = folder+f"inputs-{who}.json"
            inputs.add(filename)
            raw = z.read(filename)
            self.assertEqual(sha256(raw).hexdigest(), {
                "a": "53998cb616a6a1156c901242d7c7e52717452a05c29c6d381b4058f6c2444eb6",
                "b": "fc62da3b1438c7510c31522b818aea4089c8ef06424c17916e7688e75432ace8",
            }[who])
            data = self.check_notice_group(raw, schedules, source)
            for item, args in zip(data["trials"], matrix, strict=True):
                captures.add(self.check_notice_trial(z, folder, data, item, *args))
        self.assertEqual({name for name in z.namelist() if name.startswith(root)}, inputs | captures)
        return captures

    def check_repair_inputs(self, z, schedules):
        root = "experiments/stream-005/"
        digests = (
            "2579d1307a8cfb4aeddd5dd5125dcf62cba156148f0a8cc28d32207e0e5932b2",
            "55ff90957418d7c64e5885dd5ac075a8db34059af8ffb7e5153eb6218e4b50a9",
            "715056510cf8a0761d325540a5d4c0c44b9afd8631f4d43f11b6b8ee7860bfbd",
            "6be7e941954d8ef517880f15d3bdd29827bbebfe057fa9af9de7fe28298cf06a",
        )
        folder = root+"evidence/"
        inputs, captures = {root+"README.md"}, set()
        matrix = [(h, m, loss) for h in ("data", "ack") for m in ("keep", "data", "ack")
                  for loss in ("one", "both")]
        for source, who in enumerate("ab", 1):
            for lane in (0, 1):
                filename = folder+f"inputs-{who}-{lane}.json"
                inputs.add(filename)
                raw = z.read(filename)
                self.assertEqual(sha256(raw).hexdigest(), digests[2*(source-1)+lane])
                data = self.check_notice_group(raw, schedules, source, lane)
                for item, args in zip(data["trials"], matrix, strict=True):
                    captures.add(self.check_notice_trial(z, folder, data, item, lane, *args))
        self.assertEqual({name for name in z.namelist() if name.startswith(root)}, inputs | captures)
        return captures

    def check_route_capture(self, raw, frames, links, wave, deliveries):
        self.assertEqual(raw[:24], bytes.fromhex("d4c3b2a1020004000000000000000000ffff000001000000"))
        self.assertIs(type(frames), list)
        last, sent, kinds = (0, 0), {}, Counter()
        offset = 24
        for row in frames:
            self.assertIs(type(row), list)
            self.assertEqual(len(row), 4)
            self.assertTrue(all(type(v) is int for v in row))
            a, b, tx, rx = row
            self.assertIn((a, b), links)
            self.assertTrue(sent.get((a, b), 0) <= tx <= rx < 18_400_000)
            self.assertLessEqual(last, (rx, b))
            sent[a, b], last = tx, (rx, b)
            self.assertLessEqual(offset+16, len(raw))
            sec, usec, size, original = unpack_from("<IIII", raw, offset)
            self.assertEqual((sec-2_000_000_000, usec), divmod(rx, 1_000_000))
            self.assertTrue(21 <= size == original <= 1514)
            frame = raw[offset+16:offset+16+size]
            self.assertEqual(len(frame), size)
            kind = frame[20]
            target = b"\xff"*6 if kind == 1 else bytes([2, 0, 0, 0, 0, b])
            self.assertEqual(frame[:14], target+bytes([2, 0, 0, 0, 0, a, 136, 181]))
            kinds[kind] += 1
            offset += 16+size
        self.assertEqual(offset, len(raw))
        self.assertEqual(kinds, {1: 52, 2: 52, 3: 52, 4: 272+wave, 5: 7*deliveries, 6: 7*deliveries})

    def check_route_inputs(self, z, schedules):
        root = "experiments/route-005/"
        links = {(r["source"], r["destination"]) for r in json.loads(schedules)["edges"]}
        files, captures, seen = {root+"README.md"}, set(), set()
        for mode, wave, deliveries in (("full", 136, 6), ("primary", 97, 6), ("both", 58, 4)):
            folder = root+"evidence/"+mode+"/"
            setup, capture, index = (folder+n for n in ("bootstrap.json", "frames.pcap", "inputs.json"))
            files.update((setup, index))
            captures.add(capture)
            roster = json.loads(z.read(setup), object_pairs_hook=unique)
            self.assertEqual(set(roster), {"schema", "mode", "roster"})
            self.assertEqual((roster["schema"], roster["mode"]), ("ROUTE-005/setup/1", mode))
            self.assertIs(type(roster["roster"]), list)
            self.assertEqual(len(roster["roster"]), 42)
            for pair in roster["roster"]:
                self.assertIs(type(pair), list)
                self.assertEqual(len(pair), 2)
                for key in pair:
                    self.assertRegex(key, r"^[0-9a-f]{64}\Z")
                    self.assertNotEqual(key, "00"*32)
                    self.assertNotIn(key, seen)
                    seen.add(key)
            data = json.loads(z.read(index), object_pairs_hook=unique)
            self.assertEqual(set(data), {"schema", "mode", "setup_sha256", "capture_sha256", "frames"})
            self.assertEqual((data["schema"], data["mode"]), ("ROUTE-005/input/1", mode))
            wire = z.read(capture)
            self.assertEqual(data["setup_sha256"], sha256(z.read(setup)).hexdigest())
            self.assertEqual(data["capture_sha256"], sha256(wire).hexdigest())
            self.check_route_capture(wire, data["frames"], links, wave, deliveries)
        self.assertEqual({name for name in z.namelist() if name.startswith(root)}, files | captures)
        return captures

    def check_replay_documents(self, z, ports, series, checksums):
        manual, folder = ports + series + ".md", ports + series + "/"
        documents = {manual} | {folder + name for name in checksums}
        for guide in ("START.md", "start-ru.md"):
            notes = z.read(guide).decode()
            for path in documents:
                self.assertIn(f"({path})", notes)
        instructions = z.read(manual).decode()
        self.assertIn("(replay.md)", instructions)
        for name, digest in checksums.items():
            self.assertIn(f"({series}/{name})", instructions)
            self.assertEqual(sha256(z.read(folder+name)).hexdigest(), digest)
        return folder, documents, instructions

    def check_ethernet_inputs(self, z, ports):
        folder, documents, instructions = self.check_replay_documents(z, ports, "ethernet", {
            "attempts.jsonl": "97e6d696201a9e41300b41d41ef5d3e81c1aa9174fdd637dfa730bae2a4b9338",
            "links.json": "8438594952237de07e9522e9e573f7ae72beb2417fb2fef1d5731cee30bbeaaf",
            "results.json": "f32f524cd08b02140055acd2cfd084eb36f4f108493500f8b9802dd5df5239b7",
        })
        self.assertIn(b"INTEROP-008 Linux Ethernet replay (unscored)", z.read("evidence.md"))

        log = [json.loads(line) for line in z.read(folder+"attempts.jsonl").splitlines()]
        trials = json.loads(z.read(folder+"links.json"))["trials"]
        rows = json.loads(z.read(folder+"results.json"))
        previous = json.loads(z.read(ports+"evidence/results.json"))
        self.assertEqual(len({r["label"] for r in previous + rows}), 8)
        captures = set()
        for old, row, attempt, trial in zip(previous, rows, log, trials, strict=True):
            self.assertEqual(attempt, {k: row[k] for k in ("sender", "fault", "label")})
            name = f'{row["sender"]}-{row["fault"]}.pcap'
            self.assertIn(f"(ethernet/{name})", instructions)
            captures.add(folder+name)
            digest = sha256(z.read(folder+name)).hexdigest()
            self.assertEqual(digest, row["trace"]["pcap_sha256"])
            self.assertEqual(digest, trial["pcap_sha256"])
            self.assertNotEqual(digest, old["trace"]["pcap_sha256"])
            self.assertEqual(row, {**old, "label": row["label"],
                                   "trace": {**old["trace"], "pcap_sha256": digest}})
            self.assertEqual(len(trial["link_deltas"]), 104)
            self.assertEqual(trial["loopback_delta"], [0]*6)
        return documents, captures

    def framed_packets(self, raw):
        self.assertEqual(unpack_from("<IHHIIII", raw), (0xa1b2c3d4, 2, 4, 0, 0, 1514, 1))
        pos = 24
        while pos < len(raw):
            _, _, size, original = unpack_from("<IIII", raw, pos)
            self.assertTrue(138 <= size == original <= 1418)
            frame = raw[pos+16:pos+16+size]
            self.assertEqual(len(frame), size)
            self.assertEqual(frame[12:18], b"\x88\xb6IXB2")
            yield frame
            pos += 16 + size

    def check_sender_time(self, row, trial):
        timing = row["timing"]
        self.assertEqual(set(timing), {"stopped", "renewed", "finished", "events"})
        final = row["fault"] == "final"
        cut = 40960 if final else 20480
        events = timing["events"]
        self.assertEqual(len(events), 12 if final else 11)
        at = seen = 0
        for event in events:
            self.assertLessEqual(at, event["at"])
            self.assertLessEqual(seen, event["seen"])
            at, seen = event["at"], event["seen"]
            self.assertTrue(0 <= seen-at <= 150_000)
        self.assertTrue(seen < timing["finished"] <= min(10_000_000, trial["elapsed_us"]))

        lane = 0
        expiry = 4_000_000
        stream = iter(events)
        for first in range(0, 40961, 10240):
            batch = next(stream)
            self.assertEqual((batch["op"], batch["lane"], batch["first"]), ("batch", lane, first))
            self.assertLess(batch["at"], expiry)
            deadline = batch["at"] + (5_000_000 if first == 40960 else 1_000_000)
            self.assertEqual(batch["deadline"], deadline)
            if first == cut:
                self.assertTrue(batch["seen"] < timing["stopped"] < expiry)
                if final:
                    grant = next(stream)
                    self.assertEqual((grant["op"], grant["lane"]), ("granted", 1))
                    self.assertEqual(grant["until"], 6_700_000)
                    self.assertTrue(timing["stopped"] < timing["renewed"] < grant["seen"])
                    self.assertTrue(2_500_000 <= timing["renewed"] < expiry)
                    self.assertTrue(grant["until"]-4_500_000 <= grant["at"] < expiry)
                    expiry = grant["until"]
                else:
                    self.assertIsNone(timing["renewed"])
                lane = 1
                retry = next(stream)
                self.assertEqual((retry["op"], retry["lane"], retry["first"]), ("batch", lane, first))
                self.assertLess(timing["stopped"], retry["seen"])
                limit = batch["at"] + (7_000_000 if final else 2_000_000)
                self.assertTrue(deadline <= retry["at"] < min(limit, expiry))
                self.assertEqual(retry["deadline"], limit)
                deadline = limit
            ack = next(stream)
            self.assertEqual((ack["op"], ack["end"]), ("accepted", min(40961, first+10240)))
            self.assertEqual(ack["digest"], row["file_sha256"] if first == 40960 else "")
            self.assertLess(ack["at"], min(deadline, expiry))

    def check_interrupted_inputs(self, z, ports, series, checksums):
        folder, documents, instructions = self.check_replay_documents(z, ports, series, checksums)
        self.assertIn("(ethernet.md)", instructions)
        if series == "clock":
            self.assertIn("(outage.md)", instructions)
            self.assertIn(b"INTEROP-008 sender clock replay (unscored)", z.read("evidence.md"))
        else:
            self.assertIn(b"INTEROP-008 relay interruption replay (unscored)", z.read("evidence.md"))

        log = [json.loads(line, object_pairs_hook=unique)
               for line in z.read(folder+"attempts.jsonl").splitlines()]
        links = json.loads(z.read(folder+"links.json"), object_pairs_hook=unique)
        rows = json.loads(z.read(folder+"results.json"), object_pairs_hook=unique)
        previous = json.loads(z.read(ports+"ethernet/results.json"))
        original = json.loads(z.read(ports+"evidence/results.json"))
        prior = original + previous
        if series == "clock":
            prior += json.loads(z.read(ports+"outage/results.json"))
        self.assertEqual(len({r["label"] for r in prior + rows}), len(prior)+4)
        self.assertEqual(links["schema"], f"INTEROP-008/{series}/1")
        planned = [("python", "prefix7", 4, 319, 398813), ("python", "final", 3, 276, 325142),
                   ("go", "prefix7", 3, 318, 397395), ("go", "final", 4, 277, 325312)]
        captures = set()
        frames = octets = 0
        for case, attempt, row, trial, old in zip(planned, log, rows, links["trials"], previous,
                                                 strict=True):
            sender, fault, short, count, size = case
            self.assertRegex(row["label"], r"^[0-9a-f]{32}\Z")
            self.assertEqual(attempt, dict(sender=sender, fault=fault, label=row["label"]))
            self.assertEqual((trial["sender"], trial["fault"]), (sender, fault))
            name = f"{sender}-{fault}.pcap"
            self.assertIn(f"({series}/{name})", instructions)
            captures.add(folder+name)
            raw = z.read(folder+name)
            digest = sha256(raw).hexdigest()
            self.assertEqual(trial["pcap_sha256"], digest)
            self.assertNotIn(digest, {r["trace"]["pcap_sha256"] for r in prior})

            groups = []
            for frame in self.framed_packets(raw):
                if frame[19] == 0:
                    groups.append([])
                self.assertTrue(groups)
                self.assertEqual(frame[19], len(groups[-1]))
                groups[-1].append(frame)
            observed = sum(map(len, groups)), sum(len(frame) for group in groups for frame in group)
            self.assertEqual(observed, (count, size))
            self.assertEqual(observed, (trial["frames"], trial["octets"]))
            frames += observed[0]
            octets += observed[1]
            self.assertEqual(Counter(map(len, groups)), {7: count//7, short: 1})
            stopped = next(group[-1] for group in groups if len(group) == short)
            side, offset, seq = (0, 29440, 24) if fault == "prefix7" else (1, 40961, 5)
            self.assertEqual((stopped[11], stopped[5], stopped[18]),
                             (13 if short == 4 else 4, 7, side+1))
            self.assertEqual(unpack_from(">QQ", stopped, 62), (offset, seq))
            outage = dict(node=7, signal=9, side=side, offset=offset, ingress_hop=short-1,
                          input_sha256=sha256(stopped).hexdigest())
            trace = dict(old["trace"], pcap_sha256=digest, edges=count, octets=size)
            expected = dict(old, label=attempt["label"], outage=outage, trace=trace)
            if series == "clock":
                self.check_sender_time(row, trial)
                expected["timing"] = row["timing"]
            self.assertEqual(row, expected)
            self.assertEqual(len(trial["link_deltas"]), 104)
            self.assertEqual(trial["loopback_delta"], [0]*6)
        self.assertEqual((frames, octets), (1190, 1446662))
        self.assertEqual((frames, octets), (links["frames"], links["octets"]))
        return documents, captures

    def check_path_pairs(self, z):
        root = "experiments/stream-013/"
        manual, inputs = root+"plan.md", root+"cases.json"
        self.assertEqual({name for name in z.namelist() if name.startswith(root)},
                         {manual, inputs})
        self.assertEqual(z.read(manual), self.read(manual))
        self.assertIn(b"(cases.json)", z.read(manual))
        self.assertIn("experiments/route-001/README.md", z.namelist())
        self.assertIn("experiments/stream-006/opening.md", z.namelist())
        for guide in ("START.md", "start-ru.md"):
            for path in (manual, inputs):
                self.assertIn(f"({path})", z.read(guide).decode())
        self.assertIn(b"STREAM-013 (unscored)", z.read("evidence.md"))
        raw = z.read(inputs)
        self.assertEqual(sha256(raw).hexdigest(),
                         "1d24f08e6b36c61901a1f857e7c96c0361684f6d4be6c3879e97b6507e6213d1")
        data = json.loads(raw, object_pairs_hook=unique)
        self.assertEqual(set(data), {"schema", "cases"})
        self.assertEqual(data["schema"], "STREAM-013/cases/1")
        self.assertEqual(len(data["cases"]), 56)
        for i, row in enumerate(data["cases"], 1):
            self.assertEqual(set(row), {"id", "bytes"})
            self.assertIs(type(row["id"]), int)
            self.assertEqual(row["id"], i)
            # Some malformed binary documents are intentional, including empty input.
            self.assertEqual(bytes.fromhex(row["bytes"]).hex(), row["bytes"])
        self.assertEqual(len({row["bytes"] for row in data["cases"]}), 56)

    def check_endpoint_clocks(self, z):
        root = "experiments/stream-012/"
        window = "experiments/stream-008/final-ack.md"
        manual, index = root+"replay.md", root+"evidence/inputs.json"
        self.assertEqual({name for name in z.namelist() if name.startswith("experiments/stream-008/")},
                         {window})
        for guide in ("START.md", "start-ru.md"):
            text = z.read(guide).decode()
            for path in (window, manual, index):
                self.assertIn(f"({path})", text)
        instructions = z.read(manual).decode()
        self.assertIn("(../stream-008/final-ack.md)", instructions)
        self.assertIn("(evidence/inputs.json)", instructions)
        self.assertIn(b"STREAM-012 (unscored)", z.read("evidence.md"))
        raw = z.read(index)
        # Pin the complete input-only schedule including all six PCAP hashes.
        self.assertEqual(sha256(raw).hexdigest(),
                         "b49abe4dadfad0fae293948a554e0153266f1e12dc6e4f43e5297a0f95671970")
        data = json.loads(raw, object_pairs_hook=unique)
        self.assertEqual(set(data), {"schema", "trials"})
        self.assertEqual(data["schema"], "STREAM-012/replay/1")
        cases = [(s, c) for s in ("python", "go") for c in ("prefix7", "final", "delayed")]
        captures, labels = set(), set()
        frames = octets = 0
        for (sender, case), row in zip(cases, data["trials"], strict=True):
            self.assertEqual(set(row), {"sender", "case", "label", "capture", "sha256", "stopped_us",
                                        "renewed_us", "finished_us", "exit_us", "sender_clock",
                                        "receiver_clock"})
            self.assertEqual((row["sender"], row["case"]), (sender, case))
            self.assertRegex(row["label"], r"^[0-9a-f]{32}\Z")
            labels.add(row["label"])
            name = f"{sender}-{case}.pcap"
            self.assertEqual(row["capture"], name)
            self.assertIn(f"(evidence/{name})", instructions)
            path = root+"evidence/"+name
            captures.add(path)
            packet = z.read(path)
            self.assertEqual(sha256(packet).hexdigest(), row["sha256"])
            for frame in self.framed_packets(packet):
                frames += 1
                octets += len(frame)
            tx, rx = row["sender_clock"], row["receiver_clock"]
            prefix = case == "prefix7"
            self.assertEqual((len(tx), len(rx)), (11, 42) if prefix else (12, 38))
            self.assertEqual(row["renewed_us"] is None, prefix)
            self.assertTrue(0 < row["stopped_us"] < row["exit_us"] < row["finished_us"])
            for at, seen in tx:
                self.assertTrue(type(at) is type(seen) is int and 0 <= seen-at <= 150_000)
            for i, (sent, at, seen) in enumerate(rx):
                self.assertIs(type(seen), int)
                self.assertEqual(sent is None, i >= len(rx)-2 or (not prefix and i == 33))
                if sent is not None:
                    self.assertTrue(type(sent) is int and 0 <= sent <= seen)
                if i == len(rx)-1:
                    self.assertIsNone(at)
                else:
                    self.assertTrue(type(at) is int and 0 <= seen-at <= 150_000)
        self.assertEqual((len(labels), frames, octets), (6, 1743, 2097116))
        self.assertEqual({name for name in z.namelist() if name.startswith(root)},
                         captures | {manual, index})
        return captures

    def check_framed_inputs(self, z):
        root = "experiments/interop-008/"
        replay = root + "ports/replay.md"
        folder = root + "ports/evidence/"
        index = folder + "results.json"
        rows = z.read(index)
        self.assertEqual(sha256(rows).hexdigest(),
                         "a27a4f203cbb3b2f4864eef2d7bccaef1c41e1ccf5a9c8d574947da5f122185d")
        for guide in ("START.md", "start-ru.md"):
            notes = z.read(guide).decode()
            self.assertIn(f"({replay})", notes)
            self.assertIn(f"({index})", notes)
        instructions = z.read(replay).decode()
        self.assertIn("(evidence/results.json)", instructions)
        self.assertIn(b"INTEROP-008 frame replay (unscored)", z.read("evidence.md"))
        cases = [(s, f) for s in ("python", "go") for f in ("prefix7", "final")]
        captures, digests = set(), {}
        edges = 0
        for (sender, fault), row in zip(cases, json.loads(rows, object_pairs_hook=unique), strict=True):
            self.assertEqual((row["sender"], row["fault"]), (sender, fault))
            name = folder + f"{sender}-{fault}.pcap"
            self.assertIn(f"(evidence/{sender}-{fault}.pcap)", instructions)
            captures.add(name)
            raw, trace = z.read(name), row["trace"]
            self.assertEqual(sha256(raw).hexdigest(), trace["pcap_sha256"])
            self.assertEqual(trace["sha256"], row["file_sha256"])
            self.assertEqual(digests.setdefault(sender, trace["sha256"]), trace["sha256"])
            counts, octets = Counter(), 0
            for frame in self.framed_packets(raw):
                counts[frame[18], frame[19]] += 1
                octets += len(frame)
            data, acks = (41, 5) if fault == "prefix7" else (34, 6)
            self.assertEqual(counts, {(kind, hop): n for kind, n in ((1, data), (2, acks))
                                      for hop in range(7)})
            self.assertEqual((trace["data"], trace["acks"], trace["edges"], trace["octets"]),
                             (data, acks, sum(counts.values()), octets))
            edges += sum(counts.values())
        self.assertEqual((edges, len(set(digests.values()))), (1204, 2))
        documents, ethernet = self.check_ethernet_inputs(z, root + "ports/")
        captures.update(ethernet)
        checksums = {
            "outage": {
                "attempts.jsonl": "260eb12313bf7562a4346378af180be6540cc58cfd2e672a43f2d6eb827fd5da",
                "links.json": "0f9de73a69eaa3b5efbbcb31a04fca587c0f3761522db757c167d1323650b8d1",
                "results.json": "9dcad93d21ebe8ec333ac091ab0a0dc4169cfdccd1c4f837e09dc09ccc7b6a5e",
            },
            "clock": {
                "attempts.jsonl": "8f0a5c7aadddda1921c279d88c1a5c8f72157532f22bb70a3fc20ae176599539",
                "links.json": "e3860d6945662b7ebd28487036d9c2cb4cb1da0546d01755c53a29278ddaf6ce",
                "results.json": "682305779beee943f1b2e7b6e562071892aca1e924902cb1c8adff7384cfed70",
            },
        }
        for series, digests in checksums.items():
            extra, files = self.check_interrupted_inputs(z, root + "ports/", series, digests)
            documents.update(extra)
            captures.update(files)
        self.assertEqual({name for name in z.namelist() if name.startswith(root)},
                         {root + "client.md", CLIENT, replay, index} | documents | captures)
        return captures

    def test_exact_inputs_and_empty_forms(self):
        blob = package(self.sha, self.read, self.raw)
        self.assertEqual(blob, package(self.sha, self.read, self.raw))
        with ZipFile(BytesIO(blob)) as z:
            self.assertIsNone(z.testzip())
            self.assertEqual(len(set(z.namelist())), 263)
            self.check_path_pairs(z)
            opening = "experiments/stream-006/"
            self.assertEqual({name for name in z.namelist() if name.startswith(opening)},
                             {opening+"opening.md", opening+"example.json"})
            example = json.loads(z.read(opening+"example.json"))
            raw = b"".join(bytes.fromhex(value) for value in
                           (example["source"], *example["opens"], *example["contexts"],
                            *example["receipts"]))
            self.assertEqual(len(raw), 660)
            self.assertEqual(sha256(raw).hexdigest(),
                             "18b746e1b15062a6b198b9d68141fbf8e684c23fbd61258be6fab393e1f68f3b")
            self.assertEqual(example["transcript_sha256"], sha256(raw).hexdigest())
            self.assertEqual(example["manifest"], raw[36:92].hex())
            self.assertEqual({name for name in z.namelist() if name.startswith("experiments/interop-009/")},
                             {"experiments/interop-009/sender.md", SENDER})
            self.assertEqual(sha256(z.read(SENDER)).hexdigest(), SENDER_DIGEST)
            sender = json.loads(z.read(SENDER))["cases"]
            self.assertEqual((len(sender), sum(len(x["events"]) for x in sender)), (50, 509))
            self.assertEqual(json.loads(z.read("sender-answer-template.json")),
                             dict(cases_sha256=SENDER_DIGEST, answers=[
                                 dict(id=case["id"], steps=[dict(code="", lane=None, confirmed=None, offsets=[])
                                                            for _ in case["events"]]) for case in sender]))
            self.assertEqual(sha256(z.read(CLIENT)).hexdigest(), CLIENT_DIGEST)
            client = json.loads(z.read(CLIENT))["cases"]
            self.assertEqual((len(client), sum(len(x["records"]) for x in client)), (32, 456))
            self.assertEqual(json.loads(z.read("client-answer-template.json")),
                             dict(cases_sha256=CLIENT_DIGEST, answers=[
                                 dict(id=case["id"], steps=[dict(code="", p=None, f=None, ack=None, digest=None)
                                                            for _ in case["records"]]) for case in client]))
            for guide in ("START.md", "start-ru.md"):
                notes = z.read(guide).decode()
                for path in (CLIENT, "experiments/interop-008/client.md", "client-answer-template.json",
                             SENDER, "experiments/interop-009/sender.md", "sender-answer-template.json"):
                    self.assertIn(f"({path})", notes)
                self.assertIn("client-answer.json", notes)
                self.assertIn("sender-answer.json", notes)
            self.assertIn(b"INTEROP-008", z.read("evidence.md"))
            self.assertIn(b"INTEROP-009", z.read("evidence.md"))
            self.assertEqual({name for name in z.namelist() if name.startswith("experiments/interop-007/")},
                             {"experiments/interop-007/relay.md", TRANSIT})
            self.assertEqual(sha256(z.read(TRANSIT)).hexdigest(), TRANSIT_DIGEST)
            transit = json.loads(z.read(TRANSIT))["cases"]
            self.assertEqual((len(transit), sum(len(x["ops"]) for x in transit)), (198, 978))
            self.assertEqual(json.loads(z.read("transit-answer-template.json")),
                             dict(schema="INTEROP-007/answers/1", cases_sha256=TRANSIT_DIGEST,
                                  answers=[dict(id=x["id"], created=None, results=[None]*len(x["ops"]))
                                           for x in transit]))
            self.assertEqual({name for name in z.namelist() if name.startswith("experiments/interop-006/")},
                             {"experiments/interop-006/README.md", EXTRA})
            self.assertEqual(sha256(z.read(EXTRA)).hexdigest(), EXTRA_DIGEST)
            extra = json.loads(z.read(EXTRA))["cases"]
            self.assertEqual((len(extra), sum(len(x["events"]) for x in extra)), (96, 364))
            self.assertEqual(json.loads(z.read("extra-answer-template.json")),
                             dict(request_sha256=EXTRA_DIGEST, answers=[
                                 dict(id=case["id"], steps=[dict(code="", head="") for _ in case["events"]])
                                 for case in extra]))
            self.assertEqual({name for name in z.namelist() if name.startswith("experiments/content-003/")},
                             {"experiments/content-003/README.md", "experiments/content-003/provision.json"})
            self.assertEqual({name for name in z.namelist() if name.startswith("experiments/content-002/")},
                             {"experiments/content-002/README.md", "experiments/content-002/port.md"})
            for lab in ("stack-013", "content-001"):
                base = "experiments/"+lab+"/"
                self.assertEqual([n for n in z.namelist() if n.startswith(base)], [base+"README.md"])
            self.assertIn("experiments/stack-012/README.md", z.namelist())
            self.assertFalse(any(name.startswith("experiments/stack-012/evidence/")
                                 for name in z.namelist()))
            self.assertIn("experiments/bootstrap-006/README.md", z.namelist())
            self.assertFalse(any(name.startswith("experiments/bootstrap-006/evidence/")
                                 for name in z.namelist()))
            self.assertIn("experiments/bootstrap-005/README.md", z.namelist())
            self.assertFalse(any(name.startswith("experiments/bootstrap-005/evidence/")
                                 for name in z.namelist()))
            captures = {"experiments/stack-010/"+case+"/"+name
                        for case in ("split", "evidence/a-r-carrier-8193", "evidence/b-s-silent-8193")
                        for name in ("local.bin", "boot.pcap", "transfer.pcap")}
            captures.add("experiments/stack-010/split/relays.bin")
            directory = "experiments/route-003/evidence/"
            schedules = z.read(directory+"inputs.json")
            self.assertEqual(sha256(schedules).hexdigest(),
                             "fbe2dc3d2bd3ee7a168e704b246acdf2a93e6e6f5262144048760e0a32e55ecd")
            for trial in json.loads(schedules)["trials"]:
                name = directory+trial["capture"]
                self.assertEqual(sha256(z.read(name)).hexdigest(), trial["sha256"])
                self.assertEqual(len(trial["observed_us"]), 383)
                captures.add(name)
            self.assertEqual({name for name in z.namelist() if name.startswith(directory)},
                             {directory+s for s in ("a/transfer.pcap", "b/transfer.pcap", "inputs.json")})
            folder = "experiments/route-004/evidence/"
            clocks = z.read(folder+"inputs.json")
            self.assertEqual(sha256(clocks).hexdigest(),
                             "82a808f2a7e89ad088ffc7285d4c3992f79ac9aa0f3be885e5e9fe182df61a46")
            self.assertEqual(json.loads(clocks)["fixture_sha256"], sha256(schedules).hexdigest())
            for trial, count in zip(json.loads(clocks)["trials"], [337, 338, 345, 344], strict=True):
                name = folder+trial["capture"]
                self.assertEqual(sha256(z.read(name)).hexdigest(), trial["sha256"])
                self.assertEqual(len(trial["observed_us"]), count)
                captures.add(name)
            captures.update(self.check_route_inputs(z, schedules))
            captures.update(self.check_framed_inputs(z))
            captures.update(self.check_endpoint_clocks(z))
            captures.update(self.check_bulk_inputs(z, schedules))
            captures.update(self.check_recovery_inputs(z, schedules))
            captures.update(self.check_recovery_inputs(z, schedules, ixo3=True))
            captures.update(self.check_withdrawal_inputs(z, schedules))
            captures.update(self.check_repair_inputs(z, schedules))
            captures.update("experiments/stack-011/evidence/"+case+"/"+name
                            for case in ("a-r-carrier-8193", "b-s-silent-8193")
                            for name in ("local.bin", "policy.bin", "boot.pcap", "transfer.pcap"))
            self.assertEqual({name for name in z.namelist() if name.endswith((".bin",".pcap"))}, captures)
            for name in captures:
                self.assertEqual(z.read(name), self.read(name))
                if name.endswith("/policy.bin"):
                    raw = z.read(name)
                    local = z.read(name.removesuffix("policy.bin")+"local.bin")
                    self.assertEqual(len(raw), 116)
                    self.assertEqual(raw[:36], b"IXP4"+sha256(local).digest())
                elif name.endswith(".bin"):
                    self.assertEqual(len(z.read(name)), 312)
                    self.assertTrue(z.read(name).startswith(b"IXP3"))
            self.assertFalse(any(name.endswith("/report.json") for name in z.namelist()))
            self.assertEqual(sha256(z.read("experiments/bootstrap-003/examples.json")).hexdigest(),
                             "4620ff868f7aae62b508bca94cc6505aae81012e554fe7bcd326b7934bac681b")
            self.assertEqual(sha256(z.read("experiments/bootstrap-004/examples.json")).hexdigest(),
                             "2bf1773713c0a35b6d96f2833994b4de095656370746ac991f36b5b7ffec81eb")
            self.assertEqual(sha256(z.read("experiments/stack-009/timer-cases.json")).hexdigest(),
                             "178f915ed9a57a247802ce4ddfa7beb238773c0811e9d75d5aeb64b670746fc7")
            self.assertEqual(sha256(z.read("experiments/compact-003/examples.json")).hexdigest(),
                             "d025db8789ac5445ded3a4b409f61f425473d97ee700514eba1e1ba1fb576b50")
            self.assertEqual(z.namelist(), sorted(set(z.namelist())))
            self.assertTrue(all(i.compress_type == ZIP_STORED for i in z.infolist()))
            for path in z.namelist():
                self.assertNotIn("..", Path(path).parts)
                self.assertFalse(Path(path).is_absolute())
                self.assertNotIn("oracle", path)
                self.assertNotIn(Path(path).name, {"expected.json", "sender-answer.json"})
                self.assertTrue(path.endswith((".md", ".json")) or path in captures or
                                path in ("SHA256SUMS.txt", "experiments/interop-008/ports/ethernet/attempts.jsonl",
                                         "experiments/interop-008/ports/outage/attempts.jsonl",
                                         "experiments/interop-008/ports/clock/attempts.jsonl"))
            manifest = "".join(f"{sha256(z.read(p)).hexdigest()}  {p}\n"
                               for p in z.namelist() if p != "SHA256SUMS.txt")
            self.assertEqual(z.read("SHA256SUMS.txt").decode(), manifest)
            self.assertIn(self.sha, z.read("START.md").decode())
            self.assertEqual(sha256(z.read(RECOVERY)).hexdigest(), RECOVERY_DIGEST)
            recovery = json.loads(z.read("recovery-answer-template.json"))
            self.assertEqual(recovery["request_sha256"], RECOVERY_DIGEST)
            self.assertEqual(len(recovery["answers"]), 24)
            count = exits = 0
            for case, template in zip(json.loads(z.read(RECOVERY))["cases"], recovery["answers"], strict=True):
                self.assertEqual(case["id"], template["id"])
                for session, blank in zip(case["sessions"], template["sessions"], strict=True):
                    for cmd, reply in zip(session, blank, strict=True):
                        if cmd["stop"]:
                            self.assertEqual(reply, {"exit": 0})
                            exits += 1
                        else:
                            self.assertEqual(reply, dict(code="", head="", seq=0, tail="", decision=""))
                        count += 1
            self.assertEqual((count, exits), (256, 16))
            self.assertEqual(sha256(z.read(PORT)).hexdigest(), PORT_DIGEST)
            cases = json.loads(z.read(PORT))["cases"]
            self.assertEqual(len(cases), 40)
            self.assertEqual(sum(len(case["events"]) for case in cases), 232)
            self.assertEqual(json.loads(z.read("port-answer-template.json")),
                             dict(request_sha256=PORT_DIGEST, answers=[
                                 dict(id=case["id"], steps=[dict(code="", head="") for _ in case["events"]])
                                 for case in cases]))
            for path, template, digest, count in (
                ("request.json", "answer-template.json", DIGEST, 91),
                (BOOT, "boot-answer-template.json", BOOT_DIGEST, 48),
                (LINK, "link-answer-template.json", LINK_DIGEST, 96),
            ):
                self.assertEqual(sha256(z.read(path)).hexdigest(), digest)
                report = json.loads(z.read(template))
                self.assertEqual(report["request_sha256"], digest)
                self.assertEqual(len(report["answers"]), count)
                for i, row in enumerate(report["answers"], 1):
                    fields = {48: ("initial", "final"), 96: ("frame_sha256",)}.get(
                        count, ("action" if i <= 51 else "record",))
                    self.assertEqual(row, dict(id=i, code="", **dict.fromkeys(fields, "")))

    def test_changed_input_or_revision(self):
        for path in (BOOT, LINK, PORT, RECOVERY, EXTRA, TRANSIT, CLIENT, SENDER):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, "input revision changed"):
                package(self.sha, lambda p: self.read(p)+(b" " if p == path else b""), self.raw)
        for rev, data in ((self.sha, self.raw[:-1]), ("HEAD", self.raw)):
            with self.assertRaises(ValueError):
                package(rev, self.read, data)

    def test_existing_file_survives(self):
        with tempfile.TemporaryDirectory() as work, patch("builtins.print"):
            p = Path(work)/"test.zip"
            write_new(p, b"first")
            with self.assertRaises(FileExistsError):
                write_new(p, b"changed")
            self.assertEqual(p.read_bytes(), b"first")
