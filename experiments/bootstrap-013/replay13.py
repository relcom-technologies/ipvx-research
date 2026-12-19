"""Replay a public BOOTSTRAP-013 time round without a clock or signing keys."""

from pathlib import Path
import struct
import subprocess

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from worker13 import evaluate


def _decode(text, size):
    if type(text) is not str or len(text) != 2 * size:
        raise ValueError("time record size")
    raw = bytes.fromhex(text)
    if raw.hex() != text:
        raise ValueError("noncanonical time record")
    return raw


def _pins(keys):
    if type(keys) is not bytes or len(keys) != 128:
        raise ValueError("clock pins")
    pins = [keys[i:i+32] for i in range(0, 128, 32)]
    if len(set(pins)) != 4 or bytes(32) in pins:
        raise ValueError("clock pins")
    return pins


def _request(text, nonces=None):
    raw = _decode(text, 69)
    nonce = raw[37:]
    if nonces is not None:
        # A refused round consumes the challenge too, even across restarts.
        if nonce in nonces:
            raise ValueError("repeated clock challenge")
        nonces.add(nonce)
    if (raw[:4] != b"IQT3" or not any(raw[4:36]) or raw[36] not in (3, 4)
            or not any(nonce)):
        raise ValueError("time request")
    return raw


def _replies(replies):
    if type(replies) is not list or len(replies) > 4:
        raise ValueError("time reply list")
    return [_decode(text, 102) for text in replies]


def check_replies(keys: bytes, request: str, replies: list[str],
                  observations: list[tuple[int, int, bytes, int, int]]) -> None:
    """Verify what was issued, using the original challenge even for stale replies."""
    pins = _pins(keys)
    prefix = b"IPvX/BOOTSTRAP-013/time\x00" + _request(request)
    records = _replies(replies)
    if type(observations) is not list or len(observations) != len(records):
        raise ValueError("clock observations")
    seen = set()
    for raw, expected in zip(records, observations):
        if type(expected) is not tuple or len(expected) != 5:
            raise ValueError("clock observation shape")
        slot, height, identity, low, high = expected
        if (any(type(n) is not int for n in (slot, height, low, high))
                or slot not in (1, 2, 3, 4) or slot in seen or not 1 <= height <= 8
                or type(identity) is not bytes or len(identity) != 32 or not any(identity)
                or not 0 <= low <= high <= 30000 or high - low > 100
                or struct.unpack(">BB32sHH", raw[:38]) != expected):
            raise ValueError("clock observation mismatch")
        seen.add(slot)
        key = Ed25519PublicKey.from_public_bytes(pins[slot-1])
        try:
            key.verify(raw[38:], prefix + raw[:38])
        except InvalidSignature as exc:
            raise ValueError("clock signature") from exc


class Replay:
    """Compare both evaluators on the same input, including expected refusals."""

    def __init__(self, binary: Path, keys: bytes, profile: bytes, relay: int, nonces: set):
        _pins(keys)
        if (not isinstance(binary, Path) or type(nonces) is not set
                or type(profile) is not bytes or len(profile) != 32 or not any(profile)
                or type(relay) is not int or relay not in (3, 4)):
            raise ValueError("clock replay configuration")
        self.binary = binary.absolute()
        self.keys = keys
        self.binding = profile + bytes([relay])
        self.nonces = nonces

    def round(self, request: str, replies: list[str], rtt: int, age: int,
              floor: int) -> tuple[int, bytes, int, int] | None:
        challenge = _request(request, self.nonces)
        if challenge[4:37] != self.binding:
            raise ValueError("time request for another profile or relay")
        records = _replies(replies)
        # Too few replies or an excessive delay are valid evidence of a refusal.
        if any(type(n) is not int or not 0 <= n <= 65535 for n in (rtt, age, floor)):
            raise ValueError("time field encoding")
        raw = (b"IXT3" + self.keys + challenge
               + struct.pack(">HHHB", rtt, age, floor, len(records)) + b"".join(records))
        try:
            result = subprocess.run([self.binary], input=raw, capture_output=True,
                                    timeout=10, env={})
        except (OSError, subprocess.SubprocessError) as exc:
            raise ValueError("clock evaluator unavailable") from exc
        try:
            output = evaluate(raw)
        except ValueError:
            if (result.returncode, result.stdout, result.stderr) != (1, b"", b"REJECT\n"):
                raise ValueError("clock refusal mismatch") from None
            return None
        if (type(output) is not bytes or len(output) != 37
                or (result.returncode, result.stdout, result.stderr) != (0, output, b"")):
            raise ValueError("clock result mismatch")
        return struct.unpack(">B32sHH", output)
