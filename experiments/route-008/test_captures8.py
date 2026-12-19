"""Replay the retained losses and challenge the evidence join and recovery clock."""
from hashlib import sha256
import json
from pathlib import Path
from shutil import copytree
from tempfile import TemporaryDirectory
import unittest

from profile8 import (FAIL, HALT, HERE8, LINKS, MODES, OMIT, PEERS, REOPEN, REPORT_DOMAIN,
                      RETRY, affected, best, canonical)
from audit6 import capture, identity
from audit8 import audit, schedule


EVIDENCE = HERE8/"evidence"
SCOPE = dict(schema="ROUTE-008", failures=FAIL)


def joined(mode):
    """Authenticate and join the retained records before testing the schedule alone."""
    directory, hashes = EVIDENCE/mode, {}
    state, rows = identity(directory, mode, hashes, set(), domain=REPORT_DOMAIN, **SCOPE)
    boots, _, traffic, *_ = capture(directory, hashes, rows, mode, state, select=best, **SCOPE)
    return boots, traffic


class Captures(unittest.TestCase):
    def test_public_replay(self):
        used = set()
        for mode in MODES:
            with self.subTest(mode=mode):
                m = audit(EVIDENCE/mode, mode, used)
                changed = len(affected(mode))
                # "both" installs an intermediate session at both ends.
                # A physically captured but omitted CONFIRM cannot count.
                returns = changed + int(mode == "both")
                self.assertEqual(m["sessions"], len(LINKS)+returns)
                self.assertEqual(m["confirms"]-m["sessions"], int(OMIT[mode][2] == 3))
                self.assertEqual(m["direct_returns"], returns)
                self.assertEqual(m["ordinary_returns"], int(mode == "answer"))
                self.assertEqual(m["losses"], OMIT[mode][3])
                self.assertEqual(m["stale_probes"], 2*changed)
                self.assertEqual(m["stale_rejections"], int(mode in ("single", "passive")))
                self.assertEqual(m["crossings"], int(mode == "cross"))
                self.assertEqual(m["held"], 0 if mode == "answer" else len(FAIL[mode]))
                self.assertEqual(m["retries"], m["preboot_drops"]+m["rate_rejections"]
                                 + int(mode != "answer"))
                self.assertEqual((m["exchanges"], m["refusals"]), (6, 2))
        self.assertEqual(len(used), 2*len(MODES)*len(PEERS))
        with self.assertRaisesRegex(ValueError, "reused key"):
            identity(EVIDENCE/"single", "single", {}, used, domain=REPORT_DOMAIN, **SCOPE)

    def inconsistent(self, name, mutate, reason):
        with TemporaryDirectory() as d:
            folder = copytree(EVIDENCE/"both", Path(d)/"trial")
            target = folder/name
            raw = target.read_bytes()
            if name.endswith(".json"):
                obj = json.loads(raw)
                mutate(obj)
                raw = canonical(obj)+b"\n"
            else:
                raw = mutate(raw)
            target.write_bytes(raw)
            if name != "report.json":
                # A changed digest in the outer report must not conceal
                # a changed signed decision or altered tap bytes.
                report = folder/"report.json"
                obj = json.loads(report.read_bytes())
                obj["files"][name] = sha256(raw).hexdigest()
                report.write_bytes(canonical(obj)+b"\n")
            with self.assertRaisesRegex(ValueError, reason):
                audit(folder, "both")

    def test_omissions_are_signed_in_order(self):
        def swap(row):
            short, normal = [e for e in row["events"] if e[1] == "loss"]
            short[3], normal[3] = normal[3], short[3]
        self.inconsistent("node-7.json", swap, "invalid log signature")

    def test_wrong_scope_and_report(self):
        # Same restarted node but a different omission policy.
        with self.assertRaisesRegex(ValueError, "wrong setup"):
            audit(EVIDENCE/"both", "single")
        with self.assertRaisesRegex(ValueError, "invalid log signature"):
            identity(EVIDENCE/"both", "both", {}, set(), domain=b"IPvX/ROUTE-007/report\0",
                     **SCOPE)
        self.inconsistent("report.json", lambda o: o.update(no_ip=False), "supervisor mismatch")

    def test_omitted_bytes_must_reach_the_tap(self):
        _, traffic = joined("both")
        indices = [i for i, t in enumerate(traffic) if t[4] == "loss"]
        self.assertEqual(len(indices), 2)
        for i in indices:
            with self.subTest(record=i):
                # PCAP global header, then one record header plus Ethernet
                # and the encoded BCP bytes per physical reception.
                end = 24+sum(16+14+len(t[5].encode()) for t in traffic[:i+1])

                def damage(raw):
                    return raw[:end-1]+bytes([raw[end-1] ^ 1])+raw[end:]

                self.inconsistent("frames.pcap", damage, "capture digest")

    def test_losing_another_frame_on_the_same_port_is_different(self):
        for mode in ("single", "both"):
            with self.subTest(mode=mode):
                boots, traffic = joined(mode)
                a, b, kind, _ = OMIT[mode]
                # Exchange the loss of the first frame with that of the
                # retry in the same direction. Keep kind and count fixed.
                first, second = [i for i, (src, dst, tx, _, _, f) in enumerate(traffic)
                                 if tx >= HALT and (src, dst, f.kind) == (a, b, kind)
                                 and (kind == 3 or len(f.fields["path"]) == 1)]
                for i, decision in ((first, None), (second, "loss")):
                    src, dst, tx, rx, _, frame = traffic[i]
                    traffic[i] = src, dst, tx, rx, decision, frame
                with self.assertRaises(ValueError):
                    schedule(mode, traffic, boots)

    def test_return_deadline_is_at_initiator_reception(self):
        # Leave all CONFIRM times untouched. Delay only the first usable
        # reply, including the ordinary announcement in "answer".
        for mode, a, b, deadline in (("answer", 7, 13, 22_000_000),
                                    ("cross", 13, 7, 23_950_000),
                                    ("both", 13, 7, 23_950_000),
                                    ("single", 4, 7, 20_950_000)):
            with self.subTest(mode=mode):
                boots, traffic = joined(mode)
                i = next(i for i, (src, dst, tx, _, op, f) in enumerate(traffic)
                         if tx >= HALT and (src, dst) == (a, b) and op is None and f.kind == 4)
                _, _, tx, rx, _, frame = traffic[i]
                self.assertLessEqual(rx, deadline)
                self.assertEqual(len(frame.fields["path"]) > 1, mode == "answer")
                traffic[i] = a, b, tx, deadline+1, None, frame
                with self.assertRaises(ValueError):
                    schedule(mode, traffic, boots)

    def test_retry_uses_the_second_boot_clock(self):
        boots, traffic = joined("passive")
        first, retry = [i for i, (a, b, tx, _, _, frame) in enumerate(traffic)
                        if (a, b) == (13, 7) and tx >= HALT and frame.kind == 1]
        for i, age in ((first, REOPEN), (retry, REOPEN+RETRY)):
            with self.subTest(age=age):
                changed = traffic.copy()
                a, b, _, rx, op, frame = traffic[i]
                changed[i] = a, b, boots[a, 1]+age-1, rx, op, frame
                with self.assertRaises(ValueError):
                    schedule("passive", changed, boots)

    def test_partial_session_decisions_are_required(self):
        for mode, op in (("cross", "prefer"), ("both", "hold"), ("passive", "reject")):
            with self.subTest(mode=mode, action=op):
                boots, traffic = joined(mode)
                i = next(i for i, t in enumerate(traffic) if t[2] >= HALT and t[4] == op)
                a, b, tx, rx, _, frame = traffic[i]
                traffic[i] = a, b, tx, rx, None, frame
                with self.assertRaises(ValueError):
                    schedule(mode, traffic, boots)
