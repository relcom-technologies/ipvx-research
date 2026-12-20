"""Reproduce the portable histories and check the Python model, without native gates."""
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import check18
import model18 as model
import vectors18


class GateVectors(unittest.TestCase):
    def test_regeneration(self):
        cases, expected = vectors18.generate()
        self.assertEqual(cases, (HERE/"cases.json").read_bytes())
        self.assertEqual(expected, (HERE/"expected.json").read_bytes())
        rows = check18.decode(cases)["cases"]
        self.assertEqual(len({row["bytes"] for row in rows}), len(rows))

    def test_model_replies(self):
        cases = check18.decode((HERE/"cases.json").read_bytes())["cases"]
        answers = check18.decode((HERE/"expected.json").read_bytes())["answers"]
        codes, endings = set(), set()
        for case, answer in zip(cases, answers, strict=True):
            with self.subTest(history=case["id"]):
                self.assertEqual(answer["id"], case["id"])
                raw, data = bytes.fromhex(case["bytes"]), bytes.fromhex(answer["bytes"])
                n, tail = divmod(len(raw), model.REQUEST.size)
                self.assertEqual(answer["exit"], int(bool(tail)))
                self.assertEqual(len(data), n * model.ANSWER.size)
                self.assertEqual(model.transcript(raw), (answer["exit"], data))
                endings.add((bool(n), bool(tail)))
                closed = False
                requests = model.REQUEST.iter_unpack(raw[:n * model.REQUEST.size])
                for request, reply in zip(requests, model.ANSWER.iter_unpack(data), strict=True):
                    magic, op, code, reserved, hard, expiry, token = reply
                    self.assertEqual((magic, op, reserved), (b"IXA1", request[1], 0))
                    self.assertEqual(code == model.CLOSED, closed)
                    codes.add(code)
                    if code == model.OK:
                        self.assertTrue(0 < expiry <= hard <= 190_000_000)
                        self.assertEqual(token, request[-1] if op == model.RELEASE else model.ZERO)
                    else:
                        self.assertEqual((hard, expiry, token), (0, 0, model.ZERO))
                        closed = True
        self.assertEqual(codes, set(range(10)))
        self.assertEqual(endings, {(False, False), (False, True), (True, False), (True, True)})

    def test_first_refusal_wins(self):
        # This sample has no remaining age budget. Earlier checks take priority.
        old = model.Sample(0, 1801 * model.SECOND, 0, 0, b"s"*32)
        for request, reason in (
            (old.request(model.OBSERVE, status=4), model.FORMAT),
            (old.request(model.OBSERVE, status=3), model.BINDING),
            (old.request(model.OPEN, status=3), model.TIME),
            (old.request(model.OPEN, status=1), model.UNAVAILABLE),
            (old.request(model.OPEN, status=2), model.REVOKED),
            (old.request(model.OPEN), model.EXPIRED),
        ):
            with self.subTest(reason=reason):
                gate = model.Model()
                self.assertEqual(model.ANSWER.unpack(gate.step(request))[2], reason)
                self.assertEqual(model.ANSWER.unpack(gate.step(bytes(112)))[2], model.CLOSED)


if __name__ == "__main__":
    unittest.main()
