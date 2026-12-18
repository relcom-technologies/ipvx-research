"""BOOTSTRAP-003. The only trust inputs are supplied by the local caller."""
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
import sys

from cryptography.exceptions import InvalidSignature

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"interop-002"))
from read_boot import verify, require


@dataclass(frozen=True)
class Local:
    profile: bytes
    start: bytes
    namespace: bytes
    witnesses: tuple
    devices: tuple


def parse(local):
    require(type(local) is bytes and len(local) == 312 and local[:4] == b"IXP3", "pins")
    require(any(local[4:36]) and any(local[36:56]), "network")
    fields = tuple(local[i:i+32] for i in range(56, 312, 32))
    require(len(set(fields)) == 8 and all(map(any, fields)), "keys")
    profile = sha256(b"IPvX/BOOTSTRAP-003/profile\0"+local[4:184]).digest()
    start = sha256(b"IPvX/BOOTSTRAP-003/start\0"+profile+local[184:]).digest()
    return Local(profile, start, local[36:56], fields[:4], fields[4:])


def replay(local, capture, *, source, now, trusted):
    pins = parse(local)
    require(type(capture) is bytes and len(capture) <= 22974, "capture")
    require(type(now) is int and 0 <= now < 2**64 and trusted is True, "clock")
    case = dict(now=now, trusted=trusted, source=source, pcap=capture.hex(),
                witnesses=[key.hex() for key in pins.witnesses],
                devices=[key.hex() for key in pins.devices])
    try:
        initial, final = verify(case, profile=pins.profile, start=pins.start, namespace=pins.namespace)
    except InvalidSignature:
        raise ValueError("signature") from None
    return dict(profile=pins.profile.hex(), initial=initial, final=final)


def bounded(path, limit):
    with Path(path).open("rb") as f:
        data = f.read(limit+1)
    require(len(data) <= limit, "size")
    return data


if __name__ == "__main__":
    if len(sys.argv) != 6:
        sys.exit("usage: provision.py LOCAL.bin TRANSCRIPT.pcap SOURCE NOW --trusted-test-clock")
    try:
        require(sys.argv[5] == "--trusted-test-clock" and
                all(s.isascii() and s.isdecimal() for s in sys.argv[3:5]), "test inputs")
        result = replay(bounded(sys.argv[1], 312), bounded(sys.argv[2], 22974),
                        source=int(sys.argv[3]), now=int(sys.argv[4]), trusted=True)
    except (ValueError, OSError):
        sys.exit("REJECT")
    print(json.dumps(result, sort_keys=True))
