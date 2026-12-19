"""Use only public BOOTSTRAP-003 vectors and disposable local copies."""
from hashlib import sha256
import json
import os
from pathlib import Path
from struct import pack
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import audit7
from bcp.state import StateView


EXAMPLES = json.loads((HERE.parent/"bootstrap-003"/"examples.json").read_bytes())


def split(capture):
    offset, frames = 24, []
    for _ in range(15):
        size = int.from_bytes(capture[offset+8:offset+12], "little")
        offset += 16
        frames.append(capture[offset:offset+size])
        offset += size
    if offset != len(capture):
        raise ValueError("fixture length")
    return frames


def public(example=0, source=1):
    sample = EXAMPLES[example]
    pins = bytes.fromhex(sample["local"])
    boot = bytes.fromhex(sample["histories"][source-1]["pcap"])
    frames = split(boot)
    roster = pins[56:184]+b"".join(frame[83:147] for frame in frames[1:8:2])
    votes = []
    for slot in (3, 2, 1):
        pos = 191+64*(slot-1)
        votes.append(bytes([slot])+frames[8][pos:pos+64]+frames[12][pos:pos+64])
    return {"local.bin": pins, "source.txt": f"{source}\n".encode(), "roster.bin": roster,
            "enroll.bin": b"".join(frames[:8]), "votes.bin": b"".join(votes), "boot.pcap": boot}


def quorum(source, slots):
    """Repack the alpha fixture. Only the missing fourth test signature is new."""
    data = public(source=source)
    boot = data["boot.pcap"]
    frames = split(boot)
    seed = sha256(b"IPvX/BOOTSTRAP-003/public example alpha").digest()
    fourth = Ed25519PrivateKey.from_private_bytes(sha256(b"IPvX/BOOTSTRAP-003/test\0"+seed+b"w\x04").digest())
    votes = {i: bytes([i]) for i in slots}
    for first, last in ((8, 12), (12, 15)):
        body = frames[first][22:190]
        fourth_sig = fourth.sign(b"IPvX/BOOTSTRAP-001\0"+body)
        signatures = frames[first][191:383]+fourth_sig
        selected = {i: signatures[(i-1)*64:i*64] for i in slots}
        for i in slots:
            votes[i] += selected[i]
        record = body+bytes([sum(1 << (i-1) for i in slots)])+b"".join(selected[i] for i in sorted(slots))
        for j in range(first, last):
            frames[j] = frames[j][:20]+len(record).to_bytes(2, "big")+record+frames[j][383:]
    data["votes.bin"] = b"".join(votes.values())
    data["boot.pcap"] = boot[:24]+b"".join(
        pack("<IIII", 2_000_000_000+4*(i >= 12), i, len(f), len(f))+f for i, f in enumerate(frames))
    return data


def flip(raw, index):
    data = bytearray(raw)
    data[index] ^= 1
    return bytes(data)


class Inspector(unittest.TestCase):
    def setUp(self):
        for name in ("socket.socket", "socket.getaddrinfo", "socket.create_connection"):
            self.enterContext(patch(name, side_effect=AssertionError("network disabled")))
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.root = self.folder/"public"
        self.root.mkdir()

    def write(self, data):
        for name, value in data.items():
            (self.root/name).write_bytes(value)

    def reject(self, data, name, value):
        self.write({**data, name: value})
        with self.assertRaises(ValueError):
            audit7.audit(self.root)

    def test_six_original_examples(self):
        for i, sample in enumerate(EXAMPLES):
            for h in sample["histories"]:
                source = h["source"]
                with self.subTest(example=i, source=source):
                    data = public(i, source)
                    self.write(data)
                    self.assertEqual(audit7.audit(self.root), dict(
                        profile=sample["profile"], initial=h["initial"], final=h["final"],
                        source=source, destination=3-source, withdrawn=[source, 3-source],
                        names={"one.lab": 1, "two.lab": 2}, mask=7, witnesses=3, devices=4,
                        frames=15, octets=7749, finality_verified=False))
                    self.assertEqual({p.name: p.read_bytes() for p in self.root.iterdir()}, data)

    def test_every_quorum_and_vote_order(self):
        for source in (1, 2):
            h = EXAMPLES[0]["histories"][source-1]
            for mask in (7, 11, 13, 14, 15):
                slots = [slot for slot in (1, 2, 3, 4) if mask & 1 << (slot-1)]
                data = quorum(source, slots)
                self.write(data)
                result = audit7.audit(self.root)
                self.assertEqual((result["mask"], result["witnesses"]), (mask, len(slots)))
                self.assertEqual((result["initial"], result["final"]), (h["initial"], h["final"]))
                reversed_votes = quorum(source, slots[::-1])
                self.assertEqual(data["boot.pcap"], reversed_votes["boot.pcap"])
                self.write(reversed_votes)
                self.assertEqual(audit7.audit(self.root), result)

    def test_exact_files_and_source(self):
        data = public()
        for name, raw in data.items():
            for value in (raw[:-1], raw+b"!"):
                with self.subTest(name=name, length=len(value)):
                    self.reject(data, name, value)
        for value in (b"3\n", b"01", b"1 ", b"2\n"):
            self.reject(data, "source.txt", value)
        self.write(data)
        extra = self.root/"extra"
        extra.touch()
        with self.assertRaises(ValueError):
            audit7.audit(self.root)
        extra.unlink()
        target = self.root/"local.bin"
        target.rename(self.folder/"other")
        with self.assertRaises(ValueError):
            audit7.audit(self.root)
        target.symlink_to(self.folder/"other")
        with self.assertRaises(ValueError):
            audit7.audit(self.root)
        target.unlink()
        os.mkfifo(target)
        with self.assertRaises(ValueError):
            audit7.audit(self.root)
        target.unlink()
        self.write(data)
        alias = self.folder/"alias"
        alias.symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(ValueError):
            audit7.audit(alias)

    def test_roster_roles_pins_and_enrollment(self):
        data = public()
        roster = data["roster.bin"]
        for offset in (32, 128, 160, 352):
            for substitute in (bytes(32), roster[:32]):
                self.write({**data, "roster.bin": roster[:offset]+substitute+roster[offset+32:]})
                with self.assertRaisesRegex(ValueError, "roster keys"):
                    audit7.audit(self.root)
        for pos in (4, 36, 56, 184):
            self.reject(data, "local.bin", flip(data["local.bin"], pos))
        raw = data["enroll.bin"]
        for pos in (0, 12, 18, 19, 51, 83, 83+83, 293, -1):
            self.reject(data, "enroll.bin", flip(raw, pos))
        self.reject(data, "enroll.bin", raw[:294]+raw[:294]+raw[588:])
        # A valid independent enrollment with the same keys cannot replace the capture.
        self.reject(data, "enroll.bin", public(source=2)["enroll.bin"])

    def test_all_votes_required_at_both_heights(self):
        data = quorum(2, [4, 3, 2, 1])
        raw = data["votes.bin"]
        for bad in (raw[:258], raw[:129]+raw[:129]+raw[258:], bytes([5])+raw[1:],
                    bytes([0])+raw[1:], b"\x03"+raw[1:129]+b"\x04"+raw[130:],
                    raw[129:], quorum(1, [4, 3, 2, 1])["votes.bin"]):
            self.reject(data, "votes.bin", bad)
        for slot in range(4):
            for height in range(2):
                self.reject(data, "votes.bin", flip(raw, 129*slot+1+64*height))
        # A different valid quorum has the same two identities but different bytes.
        self.reject(public(), "boot.pcap", quorum(1, [1, 2, 4])["boot.pcap"])

    def test_bad_signature_in_every_copy_fails_before_compatibility_replay(self):
        data = quorum(1, [4, 1, 3, 2])
        for name, pos, copies in (("enroll.bin", 147, 1), ("votes.bin", 1, 4), ("votes.bin", 65, 3)):
            with self.subTest(file=name, offset=pos), patch.object(audit7.provision, "replay") as replay:
                # The device signature starts after its 83-byte question and
                # the 147-byte reply prefix. Vote signatures follow the slot.
                offset = pos+83 if name == "enroll.bin" else pos
                signature = data[name][offset:offset+64]
                self.assertEqual(data["boot.pcap"].count(signature), copies)
                changed = data["boot.pcap"].replace(signature, flip(signature, 0))
                self.reject({**data, "boot.pcap": changed}, name, flip(data[name], offset))
                replay.assert_not_called()

    def test_each_record_and_clock(self):
        data = public()
        boot = data["boot.pcap"]
        self.reject(data, "boot.pcap", flip(boot, 0))
        offset = 24
        for i, frame in enumerate(split(boot)):
            with self.subTest(index=i):
                for pos in (offset, offset+4, offset+12, offset+16, offset+15+len(frame)):
                    self.reject(data, "boot.pcap", flip(boot, pos))
            offset += 16+len(frame)

    def test_direction_and_name_checks_are_required(self):
        self.write(public())
        with patch.object(StateView, "authorize_path", return_value=2):
            with self.assertRaisesRegex(ValueError, "withdrawal missing"):
                audit7.audit(self.root)
        with patch.object(audit7, "resolve", return_value=1):
            with self.assertRaisesRegex(ValueError, "name binding"):
                audit7.audit(self.root)
        with patch.object(audit7.provision, "replay", return_value={}):
            with self.assertRaisesRegex(ValueError, "provisioning disagreement"):
                audit7.audit(self.root)

    def test_isolated_cli(self):
        self.write(public())
        result = audit7.audit(self.root)
        cmd = [sys.executable, "-I", "-B", HERE/"audit7.py"]
        for arg, ok in ((self.root, True), ("public", False), (self.folder, False)):
            proc = subprocess.run([*cmd, arg], cwd=self.folder, capture_output=True, timeout=10)
            self.assertEqual(proc.returncode == 0, ok, proc.stderr)
            self.assertEqual(proc.stdout, (json.dumps(result, sort_keys=True, indent=2)+"\n").encode()
                             if ok else b"")


if __name__ == "__main__":
    unittest.main()
