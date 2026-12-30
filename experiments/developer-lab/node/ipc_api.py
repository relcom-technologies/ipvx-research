import hashlib, json, time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
MAX_BYTES = 16384

TIMEOUT = 15

def check(ok, why):
    if not ok:
        raise ValueError(why)

def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def public(key):
    return key.public_key().public_bytes_raw().hex()

def sign(key, fields):
    return canonical([fields, key.sign(canonical(fields)).hex()])

def decode_hex(text, size=None):
    check(type(text) is str and text and len(text) % 2 == 0, "HEX_FORMAT")
    raw = bytes.fromhex(text)
    check(text == raw.hex() and (size is None or len(raw) == size), "HEX_FORMAT")
    return raw

def verify(pin, raw, expected):
    fields, signature = json.loads(raw)
    check(canonical(fields) == canonical(expected) and canonical([fields, signature]) == raw,
          "APPLICATION_BINDING")
    sig = bytes.fromhex(signature)
    check(sig.hex() == signature, "SIGNATURE_ENCODING")
    Ed25519PublicKey.from_public_bytes(decode_hex(pin, 32)).verify(sig, canonical(fields))

def send(ch, value):
    body = canonical(value)
    check(0 < len(body) <= MAX_BYTES, "IPC_SIZE")
    ch.settimeout(TIMEOUT)
    ch.sendall(len(body).to_bytes(4, "big") + body)

def read(ch):
    deadline = time.monotonic() + TIMEOUT

    def exact(size, *, header=False):
        data = bytearray()
        while len(data) < size:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("IPC_TIMEOUT")
            ch.settimeout(remaining)
            part = ch.recv(size - len(data))
            if not part:
                if not data and header:
                    raise EOFError("IPC_CLOSED")
                raise ValueError("IPC_TRUNCATED")
            data.extend(part)
        return bytes(data)

    size = int.from_bytes(exact(4, header=True), "big")
    check(0 < size <= MAX_BYTES, "IPC_SIZE")
    body = exact(size)
    result = json.loads(body)
    check(type(result) is dict and canonical(result) == body, "IPC_FORMAT")
    return result


MAX_BYTES = 26 * 1024
