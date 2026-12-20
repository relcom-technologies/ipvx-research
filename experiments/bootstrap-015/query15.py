"""Receiver retries and the source's bounded, single-checkpoint reply slot."""
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/"bootstrap-014"))
from notice14 import pack_notice, parse_notice, require
from audit7 import ether, provision
from bootstrap import digest

INTERVAL = 250_000_000
DOMAIN = b"IPvX/BOOTSTRAP-015/request\0"


def request(relay, identity, number, signer):
    require(type(relay) is int and relay in (3, 4)
            and type(number) is int and 1 <= number <= 3
            and type(identity) is bytes and len(identity) == 32 and any(identity), "IXQ5 fields")
    body = ether(relay, reply=True)+b"IXQ5"+bytes([number])+identity
    return body+signer.sign(DOMAIN+body)


class Pending:
    """One local recovery. Target and gate must agree before every request."""

    def __init__(self, path):
        self.target = self._pending(path)
        self.next_ns = 0
        self.queries = []
        self.installed = False

    @staticmethod
    def _pending(path):
        reader = path.reader
        _, height, identity = reader._time()
        require(height == 3 and reader.state() == dict(target=3, contiguous=2, installed=2)
                and reader.observe()[0]["code"] == "UNAVAILABLE", "no unresolved H3")
        return identity

    def send(self, path, transmit):
        require(not self.installed and self.next_ns is not None and path.elapsed() >= self.next_ns,
                "retry not due")
        path.tick(3000+path.elapsed()//1_000_000)
        require(self._pending(path) == self.target, "changed target")
        n = len(self.queries)+1
        raw = request(path.r, self.target, n, path.actors[path.r][0])
        sent = path.elapsed()
        transmit(raw)
        self.queries.append(dict(sent_ns=sent, frame=raw.hex()))
        self.next_ns = sent+INTERVAL if n < 3 else None

    def install(self, path, raw):
        require(not self.installed and self.queries and self._pending(path) == self.target,
                "unsolicited update")
        head = parse_notice(path.local, path.r, pack_notice(path.r, raw))
        require(head.height == 3 and head.identity == self.target, "wrong target")
        # LivePath.control uses Reader.update for IXU2. This also verifies the
        # supporting bytes and checks the ordinary committed state before use.
        path.control(raw)
        require(path.reader.state() == dict(target=3, contiguous=3, installed=3)
                and path.reader.observe()[0]["code"] == "ACTIVE", "incomplete installation")
        self.next_ns = None
        self.installed = True


class Source:
    """Caller owns the already verified full update. Isolate counters per link."""

    def __init__(self, binary, local, relay, key, full):
        require(type(key) is bytes and len(key) == 32 and any(key), "relay key")
        head = parse_notice(local, relay, pack_notice(relay, full))
        require(head.height == 3 and len(full) == 939, "not H3")
        start = 383+64*(relay-1)
        pair = full[start:start+64]
        require(key == pair[:32] and digest(pair) == provision.parse(local).devices[relay-1],
                "unbound relay")
        self.prefix = bytes([relay])+key+head.identity
        self.binary = binary
        self.full = full
        self.last = 0

    def answer(self, frame):
        require(type(frame) is bytes and len(frame) == 115, "query size")
        p = subprocess.run([self.binary], input=self.prefix+frame, capture_output=True,
                           timeout=3, env={})
        if (p.returncode, p.stdout, p.stderr) == (1, b"", b"REJECT\n"):
            return None
        require(p.returncode == 0 and not p.stderr and len(p.stdout) == 1
                and 1 <= p.stdout[0] <= 3 and p.stdout[0] == frame[18], "query checker")
        if p.stdout[0] <= self.last:
            return None
        self.last = p.stdout[0]
        return self.full
