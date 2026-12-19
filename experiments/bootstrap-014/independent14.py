"""Audit IXD4 against two IXU2 frames already authenticated by chain14."""
from hashlib import sha256


def check_cache(frames: dict, relay: int, delta: bytes, restored: str | None,
                available: bool) -> None:
    """Compare public bytes only. No signatures, live cache or installation here."""
    if type(frames) is not dict or type(relay) is not int or relay not in (3, 4):
        raise ValueError("history or relay")
    if type(available) is not bool or type(delta) is not bytes or len(delta) != 412:
        raise ValueError("cache flag or delta")
    link = bytes((2, 1, 0, 0, 0, relay, 2, 1, 0, 0, 0, 5, 0x88, 0xb5))
    prefix = link+b"IXU2"+bytes([relay])
    h2, h3 = frames.get((2, relay)), frames.get((3, relay))
    for frame, height, timestamp, mask in ((h2, 2, 2000000003, 14), (h3, 3, 2000000004, 13)):
        if (type(frame) is not bytes or len(frame) != 939 or frame[:19] != prefix
                or frame[20:26] != b"\x01\x69IXB1" or frame[190] != mask
                or int.from_bytes(frame[58:66], "big") != height
                or int.from_bytes(frame[66:74], "big") != timestamp):
            raise ValueError("full checkpoint shape")
    predecessor = sha256(b"IPvX/BOOTSTRAP-001\0"+h2[22:190]).digest()
    if (h2[19] != 0 or h3[19] not in (1, 2) or h3[74:106] != predecessor
            or h2[26:58] != h3[26:58] or h2[138:190] != h3[138:190]):
        raise ValueError("H2 to H3 transition")

    # First compare the sender's delta to the full new update. Independently
    # reconstruct it from the receiver's prior 556 bytes, even on a reported miss.
    ref = sha256(b"IPvX/BOOTSTRAP-014/support\0"+h3[383:]).digest()
    if delta != link+b"IXD4"+h3[19:20]+ref+h3[22:383]:
        raise ValueError("delta differs from H3")
    full = prefix+delta[18:19]+(361).to_bytes(2, "big")+delta[51:]+h2[383:]
    if full != h3:
        raise ValueError("H2 support cannot reproduce H3")
    if available:
        if type(restored) is not str or restored != full.hex():
            raise ValueError("restored IXU2")
    elif restored is not None:
        raise ValueError("reported restoration on a cache miss")
