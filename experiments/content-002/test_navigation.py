"""Offline checks for browser status, request identity, DNS counts and captures."""
import json
from pathlib import Path
import shutil
import tempfile
import unittest

from check_one import verify
from dispatch import dispatch
from net_counts import count
from replay_browser import replay, review

HERE = Path(__file__).resolve().parent
LAB = HERE/"evidence"


class Navigation(unittest.TestCase):
    def copy_run(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        return Path(shutil.copytree(LAB/"python", Path(tmp.name)/"python"))

    def test_recorded(self):
        self.assertEqual(review(LAB, recorded=True), [
            dict(worker=w, frames=345, transfers=3, documents=2, statuses=[200, 409, 200, 404, 404])
            for w in ("python", "go")])

    def test_wrong_document_and_id(self):
        folder = self.copy_run()
        report = json.loads((folder/"browser.json").read_bytes())
        one, cut, last = [r["request"] for r in report["history"]]
        for request in (cut, last, "0"*32, one.upper(), True):
            with self.subTest(request=request), self.assertRaises(ValueError):
                verify(folder/"first", "python", "page", request)
        shutil.copy(folder/"first"/"received.html", folder/"interrupted")
        with self.assertRaisesRegex(ValueError, "unexpected files"):
            verify(folder/"interrupted", "python", "cut", cut)
        (folder/"first"/"received.html").write_bytes(b"partial")
        with self.assertRaisesRegex(ValueError, "unexpected page"):
            verify(folder/"first", "python", "page", one)

    def test_strict_progress(self):
        folder = self.copy_run()
        report = json.loads((folder/"browser.json").read_bytes())
        request = report["history"][1]["request"]
        path = folder/"interrupted"/"progress.jsonl"
        path.write_bytes(path.read_bytes()*2)
        with self.assertRaisesRegex(ValueError, "progress mismatch"):
            verify(folder/"interrupted", "python", "cut", request)

    def test_no_cache_or_dns_substitution(self):
        folder = self.copy_run()
        path = folder/"browser.json"
        original = path.read_bytes()
        for change, value in [(("outcomes", 1, "articles"), 3), (("outcomes", 1, "status"), 200),
                              (("outcomes", 0, "no_store"), 1), (("outcomes", 2, "loopback"), False),
                              (("outcomes", 2, "screenshot"), "f"*64),
                              (("netlog", "dns_transactions_for_test_names"), 1)]:
            data = row = json.loads(original)
            for key in change[:-1]:
                row = row[key]
            row[change[-1]] = value
            path.write_text(json.dumps(data), encoding="ascii")
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "listener mismatch"):
                replay(folder, set(), "python")

    def test_replay_one_old_success(self):
        folder = self.copy_run()
        path = folder/"browser.json"
        data = json.loads(path.read_bytes())
        data["history"][2]["request"] = data["history"][0]["request"]
        path.write_text(json.dumps(data), encoding="ascii")
        with self.assertRaisesRegex(ValueError, "repeated ID"):
            replay(folder, set(), "python")

    def test_unexpected_dispatch_input(self):
        args = ["python", "sha256:"+"a"*64, "first", "d"*32, "one.lab/"]
        for index, invalid in enumerate(("shell", "latest", "../first", "0"*32, "one.lab/a")):
            with self.assertRaisesRegex(ValueError, "unexpected navigation"):
                dispatch(HERE, *args[:index], invalid, *args[index+1:])

    def test_netlog_counter_includes_real_dns_events(self):
        types = {"DNS_TRANSACTION": 1, "TCP_CONNECT_ATTEMPT": 2, "UDP_CONNECT": 3,
                 "UDP_BYTES_SENT": 4, "URL_REQUEST_START_JOB": 5}
        urls = ["http://one.lab.invalid/"]*3+["http://missing.lab.invalid/", "http://one.lab.invalid/other"]
        events = [dict(type=5, params=dict(url=u)) for u in urls]
        events += [dict(type=2, params=dict(address="127.0.0.1:12"))]*5
        events.extend([dict(type=1, params=dict(host="one.lab.invalid")),
                       dict(type=1, params=dict(host="other.invalid")), dict(type=4)])
        totals = count(dict(constants=dict(logEventTypes=types), events=events))
        self.assertEqual(totals["named_dns_events"], 1)
        self.assertEqual(totals["dns_transaction_events"], 2)
        self.assertEqual(totals["udp_send_events"], 1)
