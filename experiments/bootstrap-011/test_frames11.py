"""Short unit fixture. The disposable signers here share one process."""
from copy import deepcopy
from secrets import token_bytes
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from frames11 import audit
from issuer11 import _schedule
from path11 import PathLab
from relay9 import devices, enroll, provision
from bootstrap import DOMAIN, Pins, digest, validate
from link_record import challenge, encode
from network import PEERS, snapshot


def fixture():
    actors, pairs = devices()
    keys = {s: Ed25519PrivateKey.generate() for s in PEERS}
    witnesses = b"".join(k.public_key().public_bytes_raw() for k in keys.values())
    pins = b"".join(digest(pairs[i:i+64]) for i in range(0, 256, 64))
    local = b"IXP3"+token_bytes(52)+witnesses+pins
    profile = provision.parse(local).profile
    questions = b"".join(challenge(s, profile=profile) for s in PEERS)
    enrollment = enroll(actors, local, questions)
    p, schedule = _schedule(b"\x01"+local+enrollment)
    trust = Pins(p.profile, 0, p.start, p.witnesses)
    votes = b"".join(bytes([s])+keys[s].sign(schedule[1][1]) for s in PEERS)
    heads, heights = {}, []
    with PathLab(1, 3, local, actors, enrollment, votes) as trial:
        def probes(ms):
            trial.tick(ms)
            for n in (1, 2):
                heights.append(trial.reader.state()["installed"])
                trial.probe(n)

        for h in range(1, 7):
            mask, msg, state = schedule[h]
            signatures = b"".join(keys[s].sign(msg) for s in PEERS if mask & (1 << (s-1)))
            record = msg[len(DOMAIN):]+bytes([mask])+signatures
            heads[h] = snapshot(validate(trust, record), state, profile=p.profile, namespace=p.namespace)
            if h == 1:
                continue
            tick = 3000*(h-1)
            trial.tick(tick)
            frame = encode(3, dict(record=record.hex(), registry=state, proofs=trial.initial["proofs"]))
            if h == 4:
                try:
                    trial.reader.update(frame[:-1])
                except ValueError as exc:
                    if str(exc) != "support length":
                        raise
                else:
                    raise AssertionError("incomplete support accepted")
                probes(tick)
                trial.tick(tick+1)
            trial.reader.update(frame)
            if h == 2:
                trial.release()
            trial.renew()
            probes(tick+2)
        probes(19500)
        return trial.result(), heads, heights


class FrameReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.row, cls.heads, cls.heights = fixture()

    def test_synthetic_path(self):
        counts = audit(self.row, self.heads, self.heights)
        self.assertEqual(counts["probes"], 14)
        self.assertEqual(counts["route_renewals"], 10)
        self.assertEqual(counts["sink_frames"], 9)
        self.assertEqual(counts["blocked_before_admission"], 4)
        self.assertIs(counts["plaintext_verified"], False)

    def test_authenticate_even_when_blocked(self):
        for i, probe in enumerate(self.row["probes"]):
            if probe["outcome"] == "SENT":
                continue
            row = deepcopy(self.row)
            raw = bytearray.fromhex(probe["ingress"])
            raw[-1] ^= 1
            row["probes"][i]["ingress"] = raw.hex()
            with self.subTest(i=i), self.assertRaisesRegex(ValueError, "AUTH_FAILED"):
                audit(row, self.heads, self.heights)
            row["probes"][i].update(ingress=probe["ingress"], output=row["queued"])
            with self.subTest(i=i), self.assertRaisesRegex(ValueError, "output on refusal"):
                audit(row, self.heads, self.heights)

    def test_repeated_id_or_substituted_output(self):
        row = deepcopy(self.row)
        row["probes"][0]["id"] = row["stream_id"]
        with self.assertRaisesRegex(ValueError, "repeated application ID"):
            audit(row, self.heads, self.heights)
        row = deepcopy(self.row)
        row["probes"][0]["output"] = row["queued"]
        with self.assertRaisesRegex(ValueError, "changed DATA"):
            audit(row, self.heads, self.heights)

    def test_renewal_content_and_order(self):
        for key in ("ingress", "output", "before"):
            row = deepcopy(self.row)
            entry = row["renewals"][0]
            entry[key] = row["renewals"][2][key]
            with self.subTest(key=key), self.assertRaises(ValueError):
                audit(row, self.heads, self.heights)

    def test_wrong_installed_view(self):
        heights = [min(h, 5) for h in self.heights]
        with self.assertRaisesRegex(ValueError, "unexpected decision: FORWARD"):
            audit(self.row, self.heads, heights)
        with self.assertRaises(ValueError):
            audit(self.row, self.heads, self.heights[:-1])
