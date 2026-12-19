"""Deterministic public fixture bytes for the standalone STREAM-002 reader."""
from hashlib import sha256
import hmac
import unittest

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from probe import decode

PATH = (1, 3, 4, 7, 13, 19, 22, 2)
DATA = bytes(range(256))*5
CONTEXT = sha256(b"STREAM-002 test context").digest()


def authenticate(data, key):
    return data+hmac.new(key, data, sha256).digest()


def sample(*, kind=1, hop=0, sequence=1, total=5120, first=0, offset=1280, count=2, plain=DATA):
    path = PATH if kind == 1 else PATH[::-1]
    source, target = path[hop:hop+2]
    key = sha256(b"test link"+bytes([source, target])).digest()
    secret = sha256(b"test endpoint"+bytes([kind])).digest()
    ethernet = (b"\x02"+target.to_bytes(5, "big")+b"\x02"+source.to_bytes(5, "big")+b"\x88\xb6")
    prefix = b"IXB2"+bytes([kind])
    fields = count.to_bytes(2, "big")+CONTEXT+first.to_bytes(8, "big")+offset.to_bytes(8, "big")
    header = prefix+bytes([hop])+fields+sequence.to_bytes(8, "big")
    nonce = sha256(b"test nonce"+prefix+fields+plain).digest()[:12]
    sealed = nonce+AESGCM(secret).encrypt(nonce, plain, prefix+fields)
    expected = dict(path=path, key=key, secret=secret, context=CONTEXT, total=total,
                    kind=kind, hop=hop, sequence=sequence)
    return authenticate(ethernet+header+sealed, key), expected


class Probe(unittest.TestCase):
    def test_sealed_bytes_survive_seven_hops(self):
        for kind, plain, offset in ((1, DATA, 1280), (2, b"", 2560)):
            sealed = None
            for hop in range(7):
                raw, args = sample(kind=kind, hop=hop, sequence=2**64-1-hop, plain=plain, offset=offset)
                if sealed is None:
                    sealed = raw[78:-32]
                self.assertEqual(decode(raw, **args),
                                 dict(first=0, offset=offset, count=2, plain=plain, sealed=sealed))

    def test_final_chunk_and_digest(self):
        for total, first, count, last in ((1, 0, 1, b"x"), (10241, 1280, 8, b"y"),
                                          (1_000_000_000, 999_989_760, 8, DATA)):
            with self.subTest(total=total):
                raw, args = sample(total=total, first=first, count=count, offset=total-len(last), plain=last)
                self.assertEqual(decode(raw, **args)["plain"], last)
                digest = sha256(last).digest()
                raw, args = sample(total=total, first=first, count=count, kind=2, offset=total, plain=digest)
                self.assertEqual(decode(raw, **args)["plain"], digest)

    def test_expected_values_and_types(self):
        raw, args = sample()
        for field, variants in {
            "path": (PATH[:7], PATH[::-1], PATH[:-1]+(3,), PATH[:-1]+(True,), PATH[:-1]+(256,)),
            "total": (0, True, 5120.0, 1_000_000_001),
            "kind": (0, True, 2, 3), "hop": (-1, False, 1, 7),
            "sequence": (0, True, 2, 2**64),
            "key": (bytes(31), bytes(32), b"k"*32), "secret": (bytes(16), bytes(32), b"s"*32),
            "context": (bytes(33), bytes(32), b"c"*32),
        }.items():
            for value in variants:
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    decode(raw, **{**args, field: value})

    def test_authenticated_malformed_data(self):
        for change in (dict(count=0), dict(count=9, total=12800), dict(first=1),
                       dict(first=2560), dict(offset=1), dict(offset=2560),
                       dict(first=3840, offset=3840), dict(offset=2**64-1),
                       dict(plain=DATA[:-1]), dict(plain=b""), dict(total=1281),
                       dict(total=1280, count=2, offset=0), dict(total=1280, count=1, plain=b"")):
            raw, args = sample(**change)
            with self.subTest(fields=tuple(change)), self.assertRaises(ValueError):
                decode(raw, **args)

    def test_authenticated_malformed_acknowledgements(self):
        for total, count, offset, plain in ((5120, 2, 1280, b""), (5120, 2, 2560, bytes(32)),
                                            (2560, 2, 2560, b""), (2560, 2, 2560, bytes(31)),
                                            (1281, 2, 2560, bytes(32)), (1280, 2, 1280, bytes(32))):
            raw, args = sample(kind=2, total=total, count=count, offset=offset, plain=plain)
            with self.subTest(total=total, offset=offset), self.assertRaises(ValueError):
                decode(raw, **args)

    def test_link_authentication_and_envelope(self):
        raw, args = sample()
        for bad in (raw[:137], raw[:-1], raw+b"x", raw[:-1]+bytes([raw[-1]^1])):
            with self.assertRaises(ValueError):
                decode(bad, **args)
        for at in (0, 5, 6, 11, 13, 14, 18, 19, 22, 77):
            changed = bytearray(raw[:-32])
            changed[at] ^= 1
            with self.subTest(at=at):
                with self.assertRaisesRegex(ValueError, "link HMAC"):
                    decode(bytes(changed)+raw[-32:], **args)
                with self.assertRaises(ValueError):
                    decode(authenticate(bytes(changed), args["key"]), **args)

    def test_endpoint_authentication_after_valid_link_mac(self):
        raw, args = sample()
        # All three modified batch fields are individually valid for this stream.
        for start, replacement in ((20, b"\0\x03"), (54, (1280).to_bytes(8, "big")),
                                   (62, bytes(8)), (78, None), (90, None), (len(raw)-33, None)):
            changed = bytearray(raw[:-32])
            if replacement is None:
                changed[start] ^= 1
            else:
                changed[start:start+len(replacement)] = replacement
            with self.subTest(at=start), self.assertRaisesRegex(ValueError, "GCM tag"):
                decode(authenticate(bytes(changed), args["key"]), **args)


if __name__ == "__main__":
    unittest.main()
