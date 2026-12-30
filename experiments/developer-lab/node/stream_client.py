"""STREAM-031 application client for a pinned local service.

The caller supplies the application key, the trusted service pin and a fresh
transfer ID. Commands use separate Unix connections and are never retried by
the client. After a lost reply, check status before deciding how to proceed.
"""
import os
import socket
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ipc_api import TIMEOUT, canonical, check, decode_hex, public, read, send, sha, sign, verify


_STATUSES = {
    "ACTIVE", "STORED", "COMPLETE", "DATA", "SENT", "PENDING", "CANCELLED",
    "ALREADY_COMPLETE", "ACCESS_DENIED", "CONFLICT", "STATE_UNAVAILABLE",
    "STATE_STALE", "POLICY_DENIED", "NO_AUTHORIZED_ROUTE", "INCONCLUSIVE",
    "UNKNOWN", "INVALID",
}
_READ_LIMITS = {"read": 128, "receive_datagram": 136}


class _Channel:
    """Apply one deadline to connect, challenge, command and signed reply."""

    def __init__(self, sock):
        self._sock = sock
        self._deadline = time.monotonic() + TIMEOUT
        self.recv = sock.recv
        self.sendall = sock.sendall

    def remaining(self):
        left = self._deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("IPC_TIMEOUT")
        return left

    def settimeout(self, seconds):
        self._sock.settimeout(min(seconds, self.remaining()))


def _value(action, value):
    check(type(value) is dict and value.keys() == {"status", "confirmed", "total", "body"},
          "IPC_FIELDS")
    check(type(value["status"]) is str and value["status"] in _STATUSES, "IPC_STATUS")
    for field in ("confirmed", "total"):
        check(type(value[field]) is int and value[field] >= 0, "IPC_COUNT")
    check(value["confirmed"] <= value["total"], "IPC_PROGRESS")
    if value["status"] == "COMPLETE":
        check(value["confirmed"] == value["total"] > 0, "IPC_COMPLETE")
    if value["status"] == "DATA":
        check(action in _READ_LIMITS, "IPC_UNEXPECTED_DATA")
        raw = decode_hex(value["body"])
        check(1 <= len(raw) <= _READ_LIMITS[action], "IPC_DATA_SIZE")
        return dict(value, body=raw)
    check(value["body"] is None, "IPC_UNEXPECTED_DATA")
    return value


class Client:
    def __init__(self, path, key, server_pin):
        check(isinstance(key, Ed25519PrivateKey), "IPC_APPLICATION_KEY")
        decode_hex(server_pin, 32)
        self.path = os.fspath(path)
        self._key = key
        self.pin = public(key)
        self.server_pin = server_pin

    def _call(self, action, tid, args):
        check(any(decode_hex(tid, 16)), "IPC_TRANSFER")
        server = self.server_pin
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            channel = _Channel(sock)
            channel.settimeout(TIMEOUT)
            sock.connect(self.path)
            challenge = read(channel)
            check(challenge.keys() == {"nonce", "proof"}, "IPC_CHALLENGE")
            nonce = challenge["nonce"]
            decode_hex(nonce, 32)
            verify(server, decode_hex(challenge["proof"]), ["stream/1", nonce])

            fields = ["call/stream/1", nonce, self.pin, action, tid, args, server]
            command = dict(caller=self.pin, action=action, transfer=tid, args=args,
                           proof=sign(self._key, fields).hex())
            token = sha(canonical(command))
            send(channel, command)
            reply = read(channel)
            check(reply.keys() == {"value", "proof"}, "IPC_REPLY")
            verify(server, decode_hex(reply["proof"]),
                   ["reply/stream/1", nonce, token, reply["value"]])
            result = _value(action, reply["value"])
            if result["body"] is not None:
                expected = result["total"]
                if action == "read":
                    expected = min(_READ_LIMITS[action], expected - args["offset"])
                check(len(result["body"]) == expected, "IPC_DATA_LENGTH")
            channel.remaining()
            return result

    def open_stream(self, tid, size, digest):
        check(type(size) is int and size > 0, "IPC_LENGTH")
        decode_hex(digest, 32)
        return self._call("open_stream", tid, {"size": size, "digest": digest})

    def write(self, tid, offset, raw):
        check(type(offset) is int and offset >= 0, "IPC_OFFSET")
        check(type(raw) is bytes, "IPC_BYTES")
        return self._call("write", tid, {"offset": offset, "body": raw.hex()})

    def resume(self, tid):
        return self._call("resume", tid, {})

    def status(self, tid):
        return self._call("status", tid, {})

    def cancel(self, tid):
        return self._call("cancel", tid, {})

    def read(self, tid, offset):
        check(type(offset) is int and offset >= 0, "IPC_OFFSET")
        return self._call("read", tid, {"offset": offset})

    def send_datagram(self, tid, raw):
        check(type(raw) is bytes, "IPC_BYTES")
        return self._call("send_datagram", tid, {"body": raw.hex()})

    def receive_datagram(self, tid):
        return self._call("receive_datagram", tid, {})
