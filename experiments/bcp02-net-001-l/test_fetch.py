"""Offline tests of the direct, bounded checkpoint reader."""
from email.message import Message
import os
import signal
import ssl
import unittest
from unittest.mock import Mock, call, patch

from preflight import fetch
from preflight.fetch import SourceError, get


class FetchTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, {
            "HTTPS_PROXY": "https://proxy.invalid", "SSLKEYLOGFILE": "",
        }))
        self.context = self.enterContext(patch.object(fetch.ssl, "create_default_context"))
        self.connect = self.enterContext(patch.object(fetch, "HTTPSConnection"))
        self.conn = self.connect.return_value
        self.response = self.conn.getresponse.return_value
        self.response.status = 200
        self.response.headers = Message()
        self.response.read.return_value = b'{"ok":true}'
        self.clock = self.enterContext(patch.object(fetch, "monotonic", return_value=800.0))
        self.timer = self.enterContext(patch.object(signal, "setitimer"))
        self.alarm = self.enterContext(patch.object(signal, "signal"))
        self.busy = self.enterContext(patch.object(signal, "getitimer", return_value=(0.0, 0.0)))

    def refused(self, code, index=0):
        with self.assertRaises(SourceError) as caught:
            get(index)
        exc = caught.exception
        self.assertEqual((exc.reason, exc.args, str(exc)), (code, (code,), code))
        self.assertIsNone(exc.__context__)
        self.assertIsNone(exc.__cause__)

    def test_exact_pinned_requests(self):
        self.assertEqual(get(0), {"ok": True})
        self.assertEqual(get(1), {"ok": True})
        self.assertEqual(self.context.call_args_list, [call(), call()])
        options = dict(timeout=10.0, context=self.context.return_value)
        self.assertEqual(self.connect.call_args_list, [
            call("lodestar-sepolia.chainsafe.io", **options),
            call("checkpoint-sync.sepolia.ethpandaops.io", **options),
        ])
        headers = {"Accept": "application/json", "Accept-Encoding": "identity", "Connection": "close"}
        self.assertEqual(self.conn.request.call_args_list, [
            call("GET", "/eth/v1/beacon/headers/finalized", headers=headers),
            call("GET", "/eth/v1/beacon/states/finalized/finality_checkpoints", headers=headers),
        ])
        self.assertEqual(self.response.read.call_args_list, [call(65537)] * 2)
        self.assertEqual(self.conn.close.call_count, 2)
        self.assertEqual(self.response.close.call_count, 2)

    def test_index_types_and_pin(self):
        for bad in (False, True, 0.0, 1.0, -1, 2, "0", None, [], {}, "https://other.invalid"):
            self.refused("invalid_index", bad)
        with patch.object(fetch.launch, "REG_DIGEST", "0" * 64):
            self.refused("protocol_changed", 1)
        with patch.object(fetch.launch, "REG") as directory:
            directory.__truediv__.return_value.open.side_effect = OSError("private data")
            self.refused("protocol_changed")
        self.connect.assert_not_called()
        self.context.assert_not_called()

    def test_refuse_redirect_or_non_success(self):
        self.response.headers["Location"] = "https://other.invalid/"
        for status in (204, 301, 302, 307, 308, 404, 429, 503):
            self.response.status = status
            self.refused("http_status")
        self.assertEqual(self.connect.call_count, 8)
        self.assertEqual(self.conn.request.call_count, 8)
        self.assertEqual(self.conn.close.call_count, 8)
        self.assertEqual(self.response.close.call_count, 8)
        self.response.read.assert_not_called()

    def test_bounded_content_length_and_chunked(self):
        self.response.read.return_value = b"{}" + b" " * 65534
        self.response.headers["Content-Length"] = "65536"
        self.assertEqual(get(0), {})
        del self.response.headers["Content-Length"]
        self.response.headers["Transfer-Encoding"] = "chunked"
        self.assertEqual(get(1), {})
        self.response.read.return_value += b" "
        self.refused("response_too_large")
        del self.response.headers["Transfer-Encoding"]
        self.refused("response_too_large")
        for value in ("65537", "1" * 5000):
            self.response.headers["Content-Length"] = value
            self.refused("response_too_large")
            del self.response.headers["Content-Length"]
        self.assertEqual(self.response.read.call_args_list, [call(65537)] * 4)

    def test_ambiguous_framing_or_encoding(self):
        for headers in (
            [("Content-Length", "11")] * 2,
            [("Content-Length", "11"), ("Transfer-Encoding", "chunked")],
            [("Transfer-Encoding", "gzip")],
            [("Content-Encoding", "gzip")],
            [("Content-Length", "-1")],
            [("Content-Length", "11,11")],
        ):
            self.response.headers = Message()
            for name, value in headers:
                self.response.headers[name] = value
            self.refused("invalid_response")
        self.response.read.assert_not_called()
        self.response.headers = Message()
        self.response.headers["Content-Length"] = "12"
        self.refused("invalid_response")

    def test_utf8_objects_unique_keys_and_uint64(self):
        self.response.read.return_value = '{"π":[0,18446744073709551615,null,false]}'.encode()
        self.assertEqual(get(0), {"π": [0, 2**64 - 1, None, False]})
        for body in (
            b"", b"[]", b"false", b'{"a":1}{}', b'{"a":"\xff"}', "{}".encode("utf-16"),
            b'{"x":{"a":1,"\\u0061":2}}', b'{"a":"\\ud800"}', b'{"\\udfff":0}',
            b'{"x":' + b"[" * 2000 + b"]" * 2000 + b"}",
            b'{"x":' + b"[" * 33 + b"]" * 33 + b"}",
            *(b'{"n":' + n + b"}" for n in (
                b"-1", b"NaN", b"Infinity", b"-Infinity", b"1e50000", b"0.25",
                b"18446744073709551616", b"9" * 60000,
            )),
        ):
            self.response.read.return_value = body
            self.refused("invalid_json")

    def test_transport_cleanup_and_no_exception_leaks(self):
        for error, code in (
            (ssl.SSLCertVerificationError, "tls_error"),
            (OSError, "transport_error"),
            (TimeoutError, "timeout"),
        ):
            self.conn.request.side_effect = error("https://private.invalid")
            self.refused(code)
        self.assertEqual(self.connect.call_count, 3)
        self.assertEqual(self.conn.close.call_count, 3)
        self.conn.getresponse.assert_not_called()
        self.conn.request.side_effect = None
        self.response.read.side_effect = ConnectionError("SECRET BODY")
        self.refused("transport_error")
        self.response.close.assert_called_once()
        self.assertEqual(str(SourceError("private")), "transport_error")

    def test_no_tls_key_log(self):
        with patch.dict(os.environ, {"SSLKEYLOGFILE": "unwanted"}):
            self.refused("tls_error")
        self.context.assert_not_called()
        self.connect.assert_not_called()

    def test_elapsed_time_counts_across_operations(self):
        def spend(*args, **kwargs):
            self.clock.return_value += 4
        self.conn.request.side_effect = spend

        def headers():
            spend()
            return self.response
        self.conn.getresponse.side_effect = headers

        def body(size):
            self.clock.return_value += 2
            return b"{}"
        self.response.read.side_effect = body
        self.refused("timeout")
        self.timer.assert_has_calls([
            call(signal.ITIMER_REAL, 10.0), call(signal.ITIMER_REAL, 0),
        ])
        self.alarm.assert_has_calls([
            call(signal.SIGALRM, fetch._expire), call(signal.SIGALRM, self.alarm.return_value),
        ])
        self.conn.close.assert_called_once()
        self.response.close.assert_called_once()

    def test_interrupt_stalled_headers_and_restore_alarm(self):
        self.conn.getresponse.side_effect = lambda: self.alarm.call_args.args[1](signal.SIGALRM, None)
        self.refused("timeout")
        self.conn.request.assert_called_once()
        self.response.read.assert_not_called()
        self.conn.close.assert_called_once()
        self.timer.assert_called_with(signal.ITIMER_REAL, 0)
        self.alarm.assert_called_with(signal.SIGALRM, self.alarm.return_value)

    def test_existing_timer_or_wrong_thread(self):
        self.busy.return_value = (1, 0)
        self.refused("deadline_unavailable")
        self.busy.return_value = (0, 0)
        with patch.object(fetch.threading, "current_thread", return_value=Mock()):
            self.refused("deadline_unavailable")
        self.timer.assert_not_called()
        self.alarm.assert_not_called()
        self.connect.assert_not_called()


if __name__ == "__main__":
    unittest.main()
