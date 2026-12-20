"""Generate signed, synthetic evidence only. No workers or elapsed waits."""
from contextlib import ExitStack
from copy import deepcopy
from hashlib import sha256
import hmac
import json
from pathlib import Path
import tempfile
import unittest

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import verify14
from audit_bulk import ACK, DATA, HEADER, PACKET, PCAP
from test_audit_time import trial
from topology import mac


def frames(path, keys, payload, kind, first, pos, seq, *, nonce=None, wrong=False):
    nodes, links = path["nodes"], path["forward"]
    if kind == DATA:
        plain, key = payload[pos:pos+1280], keys["data"]
    else:
        nodes, links = nodes[::-1], path["reverse"][::-1]
        plain, key = (sha256(payload).digest() if pos == len(payload) else b""), keys["ack"]
    if wrong:
        plain = bytes([plain[0] ^ 1])+plain[1:]
    count = 2 if first == 40_960 else 8
    nonce = seq.to_bytes(12, "big") if nonce is None else nonce
    for hop, link in enumerate(links):
        header = HEADER.pack(b"IXB2", kind, hop, count, path["context"], first, pos, seq)
        if hop == 0:
            sealed = AESGCM(key).encrypt(nonce, plain, header[:5]+header[6:56])
        body = mac(nodes[hop+1])+mac(nodes[hop])+b"\x88\xb6"+header+nonce+sealed
        yield body+hmac.digest(link, body, "sha256")


def evidence(root, source, fault):
    payload = (root/f"input-{source}").read_bytes()
    tick = 0

    def clock():
        nonlocal tick
        tick += 10
        return tick

    with ExitStack() as stack:
        lab = verify14.sites.Sites(source, fault, stack)
        paths, keys = lab.admit(payload)
        lab.start_clock(clock)
        lab.cut()
        if fault == "final":
            tick = 2_500_000
            lab.extend()
        control = lab.report

    row, groups = trial(fault, grant_sent=2_510_000)
    row.update(source=source, sha256=sha256(payload).hexdigest())
    row["timing"]["events"][-1]["digest"] = row["sha256"]
    raw = bytearray(PCAP)
    seq, acks = {}, []
    for lane, kind, first, pos, start, end in groups:
        seq[lane, kind] = seq.get((lane, kind), 0)+1
        group = frames(paths[lane], keys[lane], payload, kind, first, pos, seq[lane, kind])
        for hop, frame in enumerate(group):
            now = end if hop == 6 else start+hop
            raw.extend(PACKET.pack(*divmod(now, 1_000_000), len(frame), len(frame)))
            raw.extend(frame)
            if hop == 0 and kind == ACK:
                acks.append(frame.hex())

    lost = (ACK, 40_960, 43_520, 5) if fault == "final" else (DATA, 20_480, 29_440, 24)
    row["lost"] = next(frames(paths[0], keys[0], payload, *lost)).hex()
    if fault == "final":
        acks.insert(4, row["lost"])
    answers = [r for _, _, r in row["receiver"] if r.get("ack")]
    for reply, ack in zip(answers, acks, strict=True):
        reply["ack"] = ack
    folder = root/f"{source}-{fault}"
    folder.mkdir()
    (folder/"control.json").write_text(json.dumps(control))
    (folder/"trial.json").write_text(json.dumps(row))
    (folder/"control.pcap").write_bytes(lab.capture)
    (folder/"bulk.pcap").write_bytes(raw)
    return row, control, bytes(raw), paths, keys, payload, lost


class Evidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.root = Path(tmp.name)
        cases = (verify14.HERE.parent/"stream-013"/"cases.json").read_bytes()
        (cls.root/"input-1").write_bytes(cases[:43_520])
        (cls.root/"input-2").write_bytes(cases[-43_520:])
        cls.inputs = {k: evidence(cls.root, *k) for k in verify14.CASES}

    def test_complete_replay(self):
        rows = verify14.verify(self.root)
        self.assertEqual([(r["source"], r["fault"]) for r in rows], list(verify14.CASES))
        self.assertEqual(sum(r["control_frames"] for r in rows), 1308)
        self.assertEqual(sum(r["edges"] for r in rows), 1218)
        self.assertEqual(sum(r["octets"] for r in rows), 1_548_820)
        self.assertEqual([r["wait_us"] for r in rows], [1_000_000, 5_000_000]*2)
        for row in rows:
            self.assertEqual([p[0] for p in row["paths"]], [row["source"]]*2)

    def test_loss_and_receiver(self):
        for fault in ("prefix7", "final"):
            row, _, raw, paths, keys, payload, lost = self.inputs[1, fault]
            args = raw, paths[0], keys[0], payload
            verify14.submissions(row, *args)
            for changed in (dict(wrong=True), dict(nonce=(1).to_bytes(12, "big"))):
                frame = next(frames(paths[0], keys[0], payload, *lost, **changed))
                with self.assertRaisesRegex(ValueError, "lost frame contents|repeated lost nonce"):
                    verify14.submissions(dict(row, lost=frame.hex()), *args)
            for index in (5, 76, -1):
                damaged = bytearray.fromhex(row["lost"])
                damaged[index] ^= 1
                with self.assertRaises(ValueError):
                    verify14.submissions(dict(row, lost=damaged.hex()), *args)
            altered = deepcopy(row)
            replies = [r for _, _, r in altered["receiver"] if r.get("ack")]
            replies[-1]["ack"] = "00"*170
            with self.assertRaisesRegex(ValueError, "receiver ACK bytes"):
                verify14.submissions(altered, *args)

    def test_refresh_clock_and_session_reuse(self):
        row, control, _, paths, keys, _, _ = self.inputs[2, "final"]
        timing = row["timing"]
        check = verify14.control_clock
        self.assertGreater(check(control, timing), 0)
        origin = control["observed_us"][319]
        for field, stamp in (("start_us", 2_499_999), ("end_us", timing["renewed"]+1),
                             ("end_us", 3_000_020)):
            changed = deepcopy(control)
            changed["renewals"][0][field] = origin+stamp
            with self.assertRaises(ValueError):
                check(changed, timing)
        late = deepcopy(timing)
        granted = next(e for e in late["events"] if e["op"] == "granted")
        granted["seen"] = control["renewals"][0]["start_us"]-origin+500_000
        with self.assertRaisesRegex(ValueError, "worker renewal"):
            check(control, late)
        changed = deepcopy(control)
        changed["observed_us"][12] += 1
        with self.assertRaisesRegex(ValueError, "setup clock"):
            check(changed, timing)
        seen = set()
        verify14.freshness(self.root/"2-final", paths, keys, seen)
        with self.assertRaisesRegex(ValueError, "reused session"):
            verify14.freshness(self.root/"2-final", paths, keys, seen)

    def test_strict_files_and_trial(self):
        folder = self.root/"1-prefix7"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/"input-1").write_bytes((self.root/"input-1").read_bytes())
            case = root/folder.name
            case.mkdir()
            for item in folder.iterdir():
                (case/item.name).write_bytes(item.read_bytes())
            trial_file = case/"trial.json"
            row = json.loads(trial_file.read_bytes())
            for content in ('{"source":1,"source":1}', " "*131073,
                            json.dumps(dict(row, source=True)), json.dumps(dict(row, extra=0))):
                trial_file.write_text(content)
                with self.assertRaises(ValueError):
                    verify14.read(root, 1, "prefix7")
            trial_file.write_text(json.dumps(row))
            (root/"input-1").write_bytes(bytes(43_520))
            with self.assertRaisesRegex(ValueError, "input bytes"):
                verify14.read(root, 1, "prefix7")
            (case/"stopped.json").touch()
            with self.assertRaisesRegex(ValueError, "contents"):
                verify14.read(root, 1, "prefix7")


if __name__ == "__main__":
    unittest.main()
