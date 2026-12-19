"""Cross-check synthetic cold starts. These files are never enrollment authority."""
from hashlib import sha256
import json
from pathlib import Path
import secrets
import tempfile
import unittest
from unittest.mock import patch

from make_lab import examples, sample, save, encode
from provision import parse, replay

HERE = Path(__file__).resolve().parent
DIGEST = "4620ff868f7aae62b508bca94cc6505aae81012e554fe7bcd326b7934bac681b"


def history(case, i):
    return bytes.fromhex(case["histories"][i]["pcap"])


def inputs(case):
    return bytes.fromhex(case["local"])


def check_one(test, case):
    pins = parse(inputs(case))
    test.assertEqual((pins.profile.hex(), pins.start.hex()), (case["profile"], case["start"]))
    for h in case["histories"]:
        got = replay(inputs(case), bytes.fromhex(h["pcap"]), source=h["source"], now=h["now"], trusted=True)
        test.assertEqual(got, dict(profile=case["profile"], initial=h["initial"], final=h["final"]))


class Provisioning(unittest.TestCase):
    def setUp(self):
        for name in ("socket.socket", "socket.getaddrinfo", "socket.create_connection"):
            self.enterContext(patch(name, side_effect=AssertionError("network disabled")))
        self.cases = json.loads((HERE/"examples.json").read_bytes())

    def test_examples(self):
        raw = (HERE/"examples.json").read_bytes()
        self.assertEqual(sha256(raw).hexdigest(), DIGEST)
        self.assertEqual(encode(examples()), raw)
        self.assertEqual(len(self.cases), 3)
        self.assertEqual(inputs(self.cases[0])[:56], inputs(self.cases[1])[:56])
        self.assertNotEqual(inputs(self.cases[0])[:56], inputs(self.cases[2])[:56])
        for k in ("profile", "start"):
            self.assertEqual(len({case[k] for case in self.cases}), 3)
        for case in self.cases:
            check_one(self, case)

    def test_cross_use(self):
        for case in self.cases:
            for other in self.cases:
                if case is other:
                    continue
                for i in range(2):
                    with self.assertRaises(ValueError):
                        replay(inputs(other), history(case, i), source=i+1, now=2000000004, trusted=True)

    def test_inputs(self):
        for j, case in enumerate(self.cases):
            key = inputs(case)
            other = self.cases[(j+1)%3]
            for bad in (key[:311], key+b"!", bytes(4)+key[4:], key[:4]+bytes(32)+key[36:],
                        key[:36]+bytes(20)+key[56:], key[:56]+key[88:120]+key[88:],
                        key[:184]+key[56:88]+key[216:], key[:280]+bytes(32)):
                with self.assertRaises(ValueError):
                    parse(bad)
            for i in range(2):
                primary, foreign = history(case, i), history(other, i)
                base = dict(local=key, capture=primary, source=i+1, now=2000000004, trusted=True)

                def reject(**changes):
                    with self.assertRaises(ValueError):
                        replay(**dict(base, **changes))

                for pos in (4, 36, 56, 184):
                    reject(local=key[:pos]+bytes([key[pos]^1])+key[pos+1:])
                # Replace three complete withdrawal records, then only
                # the final two proofs. The original signed head stays.
                at = 24
                for _ in range(12):
                    at += 16+int.from_bytes(primary[at+8:at+12], "little")
                reject(capture=primary[:at]+foreign[at:])
                self.assertNotEqual(primary[-300:], foreign[-300:])
                reject(capture=primary[:-300]+foreign[-300:])
                reject(source=2-i)
                reject(trusted=False)
                reject(now=2000000300)
                reject(capture=bytes(22975))
                reject(capture=primary[:-1])

    def test_local_generation(self):
        fresh = sample(secrets.token_bytes(32), secrets.token_bytes(32), secrets.token_bytes(20))
        check_one(self, fresh)
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)/"new"
            save(directory, fresh)
            self.assertEqual(set(p.name for p in directory.iterdir()),
                             {"local.bin", "1.pcap", "2.pcap", "expected.json"})
            self.assertEqual((directory/"local.bin").read_bytes(), inputs(fresh))
            for i in (0, 1):
                self.assertEqual((directory/f"{i+1}.pcap").read_bytes(), history(fresh, i))
            with self.assertRaises(FileExistsError):
                save(directory, fresh)
