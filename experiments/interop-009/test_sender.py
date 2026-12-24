"""Reproduce the fixed histories and compare both live local worker interfaces."""
from collections import Counter
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import Mock

import ports


HERE = Path(__file__).resolve().parent


class Sender(unittest.TestCase):
    def execute(self, script, *args):
        return subprocess.check_output([sys.executable, "-I", "-B", HERE/script, *args],
                                       cwd=HERE, timeout=100)

    def test_histories_and_decisions(self):
        raw = self.execute("generate.py")
        self.assertEqual(raw, (HERE/"cases.json").read_bytes())
        histories = ports.cases(raw)
        self.assertEqual(len(histories), 50)
        self.assertEqual(len({json.dumps(x["events"], sort_keys=True) for x in histories}), 50)
        result = self.execute("model.py", "cases.json")
        self.assertEqual(result, (HERE/"expected.json").read_bytes())
        rows = json.loads(result)["answers"]
        self.assertEqual([x["id"] for x in rows if x["steps"][-1]["code"] == "DONE"],
                         [1, 2, 3, 6, 7, 11, 14, 15, 33, 37, 44, 48, 49])
        steps = [s for row in rows for s in row["steps"]]
        self.assertEqual(Counter(s["code"] for s in steps),
                         dict(SEND=147, SWITCH=16, ACK=110, GRANT=99, DONE=13, STOP=124))
        self.assertEqual(sum(len(s["offsets"]) for s in steps), 1001)
        for row in rows:
            stopped = next((i for i, s in enumerate(row["steps"]) if s["code"] == "STOP"), None)
            if stopped is not None:
                tail = row["steps"][stopped:]
                self.assertGreater(len(tail), 1)
                self.assertTrue(all(x == tail[0] for x in tail))

    def test_ports(self):
        for language in ("python", "go"):
            with self.subTest(language=language):
                answer = self.execute("ports.py", language, "cases.json")
                self.assertEqual(answer, (HERE/"expected.json").read_bytes())

    def test_exit_is_part_of_each_terminal_response(self):
        event = dict(op="finish", now=1)
        for reply, status in [({"error": "STOP"}, 1), ({"done": True}, 0)]:
            for code, extra in [(-9, b""), (1-status, b""), (status, b"x")]:
                with self.subTest(reply=reply, code=code, extra=extra):
                    tx = Mock()
                    tx.request.return_value = reply
                    tx.process.wait.return_value = code
                    tx.process.stdout.read.return_value = extra
                    with self.assertRaises(ValueError):
                        ports.replay(tx, [], [event])
        tx = Mock()
        tx.request.return_value = {"error": "STOP"}
        tx.process.wait.return_value = 1
        tx.process.stdout.read.return_value = b""
        steps = ports.replay(tx, [], [event, event])
        self.assertEqual([x["code"] for x in steps], ["STOP", "STOP"])
        tx.request.assert_called_once_with(**event)
