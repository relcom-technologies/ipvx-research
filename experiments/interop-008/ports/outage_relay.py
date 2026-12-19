"""A single, disposable INTEROP-007 relay behind two private pipes."""
from contextlib import contextmanager
from hashlib import sha256
import hmac
from pathlib import Path
import signal
from struct import Struct
import subprocess
import sys
import tempfile


SCRIPT = Path(__file__).resolve()
sys.path.insert(0, str(SCRIPT.parents[2]/"interop-007"))
from binding import Relay, uint


SETUP = Struct(">8s32s128s")
GRANT = Struct(">QQ")
CLOCK = Struct(">Q")
FRAME = Struct(">BQH")
READY = b"READY_TO_FORWARD"
PRIMARY = (1, 3, 4, 7, 13, 19, 22, 2)
TOTAL = 40_961


class StoppedRelay(Exception):
    """Only raised after the planned termination has been confirmed."""


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read(stream, size):
    raw = stream.read(size)
    require(len(raw) == size, "short relay pipe message")
    return raw


def write(stream, raw):
    require(stream.write(raw) == len(raw), "short relay pipe write")
    stream.flush()


def serve(library):
    """The child has no intervention schedule. Every frame needs a release."""
    incoming, outgoing = sys.stdin.buffer, sys.stdout.buffer
    nodes, context, keys = SETUP.unpack(read(incoming, SETUP.size))
    require(tuple(nodes) in (PRIMARY, PRIMARY[::-1]), "unexpected relay path")
    with Relay(library, 0, nodes.index(7), TOTAL, nodes, context, keys) as relay:
        write(outgoing, b"7")
        while op := incoming.read(1):
            if op == b"G":
                relay.grant(*GRANT.unpack(read(incoming, GRANT.size)))
                write(outgoing, b"G")
            elif op == b"C":
                current = relay.current(*CLOCK.unpack(read(incoming, CLOCK.size)))
                write(outgoing, b"1" if current else b"0")
            else:
                require(op == b"F", "unknown relay operation")
                side, now, size = FRAME.unpack(read(incoming, FRAME.size))
                require(138 <= size <= 1418, "invalid frame size")
                raw = read(incoming, size)
                output = relay.frame(side, now, raw)
                require(relay.current(now), "grant not current")
                write(outgoing, READY + sha256(raw).digest() + sha256(output).digest())
                require(read(incoming, 1) == b"R" and relay.current(now), "missing release")
                write(outgoing, output)


class Outage:
    """One-use factory for primary relay 7. The caller bounds the entire trial."""

    def __init__(self, fault):
        require(fault in ("prefix7", "final"), "unknown intervention")
        self.fault = fault
        self.report = None
        self.used = False

    @contextmanager
    def __call__(self, library, lane, index, total, nodes, context, keys):
        require(not self.used, "relay cannot restart")
        self.used = True
        nodes = tuple(uint(node, 8) for node in nodes)
        require(uint(lane, 8) == 0 and uint(total, 64) == TOTAL
                and nodes in (PRIMARY, PRIMARY[::-1]) and uint(index, 8) == nodes.index(7),
                "expected primary relay 7")
        require(type(context) is bytes and len(context) == 32 and type(keys) is bytes
                and len(keys) == 128 and Path(library).is_absolute(), "invalid setup")
        args = [sys.executable, "-I", "-S", "-B", SCRIPT, "--relay", library]
        with tempfile.TemporaryDirectory() as work, subprocess.Popen(
                args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                close_fds=True, cwd=work, env={}) as child:
            try:
                write(child.stdin, SETUP.pack(bytes(nodes), context, keys))
                require(read(child.stdout, 1) == b"7", "relay startup")
                yield _Port(self, child, index, nodes, keys)
                # ExitStack.close() also enters here after a confirmed stop.
                if self.report is None:
                    child.stdin.close()
                    require(child.wait(timeout=2) == 0 and child.stdout.read(1) == b"", "relay exit")
            finally:
                if child.poll() is None:
                    child.kill()  # Cleanup cannot produce an intervention report.


class _Port:
    def __init__(self, owner, child, index, nodes, keys):
        self.owner, self.child = owner, child
        self.index, self.nodes = index, tuple(nodes)
        self.send_keys = keys[32:64], keys[96:128]
        self.forwarded = [0, 0]

    def request(self, raw, size):
        require(self.child.poll() is None, "relay already exited")
        write(self.child.stdin, raw)
        return read(self.child.stdout, size)

    def grant(self, now, until):
        request = b"G" + GRANT.pack(uint(now, 64), uint(until, 64))
        require(self.request(request, 1) == b"G", "grant failed")

    def current(self, now):
        status = self.request(b"C" + CLOCK.pack(uint(now, 64)), 1)
        require(status in (b"0", b"1"), "invalid grant status")
        return status == b"1"

    def frame(self, side, now, raw):
        require(uint(side, 8) <= 1 and type(raw) is bytes and 138 <= len(raw) <= 1418,
                "invalid frame")
        command = b"F" + FRAME.pack(side, uint(now, 64), len(raw)) + raw
        ready = self.request(command, len(READY)+64)
        digest = sha256(raw)
        # Check the result commitment independently before deciding to release it.
        header = bytearray(raw[:-32])
        header[5], header[11] = self.nodes[self.index + (1 if side == 0 else -1)], 7
        header[19] += 1
        out_digest = sha256(header + hmac.digest(self.send_keys[side], header, "sha256")).digest()
        require(ready == READY + digest.digest() + out_digest, "relay readiness mismatch")

        wanted = (0, 20_480, 29_440, 24) if self.owner.fault == "prefix7" else (1, 40_960, TOTAL, 5)
        first, offset, seq = (int.from_bytes(raw[i:i+8], "big") for i in (54, 62, 70))
        if (side, first, offset, seq) == wanted:
            require(self.forwarded == ([23, 2] if side == 0 else [33, 4]), "prior forwards")
            require(self.child.poll() is None, "premature relay exit")
            self.child.kill()
            require(self.child.wait(timeout=2) == -signal.SIGKILL and self.child.stdout.read(1) == b"",
                    "unconfirmed relay stop or leaked output")
            self.owner.report = dict(node=7, signal=9, side=side, input_sha256=digest.hexdigest(),
                                     offset=offset, ingress_hop=raw[19])
            raise StoppedRelay("relay 7 stopped before release")

        result = self.request(b"R", len(raw))
        require(sha256(result).digest() == out_digest, "relay output mismatch")
        self.forwarded[side] += 1
        return result


if __name__ == "__main__":
    require(len(sys.argv) == 3 and sys.argv[1] == "--relay", "invalid relay invocation")
    serve(sys.argv[2])
