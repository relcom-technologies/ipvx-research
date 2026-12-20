"""One direct HTTPS read from a pinned REG-001-LC source, without retries."""
from contextlib import closing, contextmanager
from hashlib import sha256
from http.client import HTTPSConnection
import json
import os
import signal
import ssl
import threading
from time import monotonic
from urllib.parse import urlsplit

from preflight import launch


LIMIT = 64 * 1024
SECONDS = 10
REASONS = frozenset({
    "invalid_index", "protocol_changed", "deadline_unavailable", "timeout",
    "tls_error", "transport_error", "http_status", "invalid_response",
    "response_too_large", "invalid_json",
})


class SourceError(Exception):
    """Only a fixed reason code may leave this adapter."""

    def __init__(self, reason):
        self.reason = reason if type(reason) is str and reason in REASONS else "transport_error"
        super().__init__(self.reason)


def _source(index):
    if type(index) is not int or index not in (0, 1):
        raise SourceError("invalid_index")
    try:
        with (launch.REG / "protocol.json").open("rb") as stream:
            plan = stream.read(LIMIT + 1)
        if sha256(plan).hexdigest() != launch.REG_DIGEST:
            raise SourceError("protocol_changed")
        urls = json.loads(plan)["helios"]["checkpoint_sources"]
        url = urlsplit(urls[index])
        if (len(urls) != 2 or url.scheme != "https" or not url.hostname
                or url.netloc != url.hostname or not url.path.startswith("/")
                or url.query or url.fragment):
            raise SourceError("protocol_changed")
        return url
    except (OSError, ValueError, KeyError, TypeError, IndexError):
        raise SourceError("protocol_changed") from None


class _Expired(BaseException):
    """Interrupt even a blocking resolver or a trickle of HTTP headers."""


def _expire(signum, frame):
    raise _Expired


def _remaining(end):
    left = end - monotonic()
    if left <= 0:
        raise _Expired
    return left


@contextmanager
def _deadline():
    # The Linux preflight runs in the main thread. A socket timeout alone
    # covers individual blocking operations, not the entire exchange.
    end = monotonic() + SECONDS
    if (threading.current_thread() is not threading.main_thread()
            or any(signal.getitimer(signal.ITIMER_REAL))):
        raise SourceError("deadline_unavailable")
    previous = signal.signal(signal.SIGALRM, _expire)
    try:
        signal.setitimer(signal.ITIMER_REAL, _remaining(end))
        yield end
        _remaining(end)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def _pairs(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError
        obj[key] = value
    return obj


def _uint64(token):
    if len(token) > 20 or token.startswith("-") or int(token) >= 2**64:
        raise ValueError
    return int(token)


def _reject(token):
    raise ValueError


def _validate(value, depth=0):
    if depth > 32:
        raise ValueError
    if type(value) is str:
        value.encode("utf-8")  # JSON escapes can introduce unpaired surrogates.
    elif type(value) is dict:
        for key, item in value.items():
            key.encode("utf-8")
            _validate(item, depth + 1)
    elif type(value) is list:
        for item in value:
            _validate(item, depth + 1)


def _decode(body):
    try:
        doc = json.loads(body.decode("utf-8"), object_pairs_hook=_pairs,
                         parse_constant=_reject, parse_float=_reject, parse_int=_uint64)
        if type(doc) is not dict:
            raise ValueError
        _validate(doc)
        return doc
    except (ValueError, RecursionError, OverflowError):
        raise SourceError("invalid_json") from None


def _header(response, name):
    values = response.headers.get_all(name, [])
    if len(values) > 1:
        raise SourceError("invalid_response")
    return values[0].strip().lower() if values else None


def _body(response):
    if response.status != 200:
        raise SourceError("http_status")
    transfer = _header(response, "Transfer-Encoding")
    length = _header(response, "Content-Length")
    if (_header(response, "Content-Encoding") not in (None, "identity")
            or transfer not in (None, "chunked")
            or (transfer is not None and length is not None)):
        raise SourceError("invalid_response")
    if length is not None:
        if not length.isascii() or not length.isdigit():
            raise SourceError("invalid_response")
        if len(length) > 20 or int(length) > LIMIT:
            raise SourceError("response_too_large")
    body = response.read(LIMIT + 1)
    if len(body) > LIMIT:
        raise SourceError("response_too_large")
    if length is not None and len(body) != int(length):
        raise SourceError("invalid_response")
    return body


def _read(index):
    with _deadline() as end:
        url = _source(index)
        # create_default_context can enable logging TLS secrets via the environment.
        if os.environ.get("SSLKEYLOGFILE"):
            raise SourceError("tls_error")
        context = ssl.create_default_context()
        with closing(HTTPSConnection(url.hostname, timeout=_remaining(end),
                                     context=context)) as conn:
            conn.request("GET", url.path, headers={
                "Accept": "application/json", "Accept-Encoding": "identity", "Connection": "close",
            })
            _remaining(end)
            with closing(conn.getresponse()) as response:
                _remaining(end)
                body = _body(response)
                _remaining(end)
                return _decode(body)


def get(index):
    """Read one JSON object. No URL, response text or exception chain is returned."""
    try:
        return _read(index)
    except SourceError as exc:
        reason = exc.reason
    except (_Expired, TimeoutError):
        reason = "timeout"
    except ssl.SSLError:
        reason = "tls_error"
    except Exception:
        reason = "transport_error"
    # Outside the handlers, so __context__ cannot retain transport diagnostics.
    raise SourceError(reason)
