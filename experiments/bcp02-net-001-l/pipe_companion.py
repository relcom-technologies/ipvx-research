"""One local Python state reader for the NET-001-L process comparison."""
import math
import sys
from unittest.mock import patch

from adapters.bcp02.binding import Selection
from bcp.wire import Checkpoint, Reject
from cadence import check
from freshness import SECOND, _ns
from lightclient.bcp02.tests.test_light import LightChain
from publication_trial import path_result
from state_pipe import PipePort


def checkpoint(word):
    if word == "-":
        return None
    data = bytes.fromhex(word)
    check(len(data) == 80, "invalid checkpoint")
    return Checkpoint(int.from_bytes(data[:8], "big"), data[8:40], data[40:72], int.from_bytes(data[72:], "big"))


def exact(ns):
    # The fixture uses integral UTC seconds and representable monotonic bins.
    t = ns/SECOND
    if _ns(t) < ns:
        t = math.nextafter(t, math.inf)
    check(_ns(t) == ns, "not a representable test sample")
    return t


def main(fd, marker):
    kind, key, fingerprint, *ids = input().split()
    check(kind in ("S", "T") and len(ids) == 9, "bad setup")
    route = (1, 3, 2) if kind == "S" else (1, 2, 3)
    rules = [bytes.fromhex(x) for x in ids[3:]]
    scope = Selection(tuple(int(v, 16) for v in ids[:3]), tuple(rules[:4]), tuple(rules[4:]))
    binding = LightChain().light
    check(binding.fingerprint.hex() == fingerprint, "unknown test deployment")
    port = PipePort(fd, bytes.fromhex(key), binding, scope, publication=marker,
                    monotonic=lambda: next(ticks), wall=lambda: next(walls))
    print("ready", flush=True)
    for line in sys.stdin:
        op, t0, w0, t1, w1, wanted, saved, pause = line.split()
        check(op == "Q" and pause in ("0", "1"), "bad query")
        begin = 0 if port._failure is None else 1
        ticks = iter((exact(int(t0)), exact(int(t1)))[begin:])
        walls = iter((exact(int(w0)), exact(int(w1)))[begin:])
        committed = port._committed
        count = 0

        def observe():
            nonlocal count
            count += 1
            if count == 2 and pause == "1":
                print("drained", flush=True)
                check(input() == "resume", "lost test barrier")
            return committed()

        with patch.object(port, "_committed", observe):
            try:
                view = port.read(scope, now=int(w0)//SECOND, clock_trusted=True,
                                 packet_checkpoint=checkpoint(wanted),
                                 confirmed_core_checkpoint=checkpoint(saved)).view
            except Reject as err:
                state, forward, reverse = err.code, "-", "-"
            else:
                state = "ACCEPT"
                forward = path_result(view, route)
                reverse = path_result(view, route[::-1])
        decoded = port._latest.checkpoint.number if port._latest else "-"
        print(state, port._sequence, decoded, forward, reverse, flush=True)


if __name__ == "__main__":
    with patch("socket.socket.connect", side_effect=AssertionError("network forbidden")):
        main(*map(int, sys.argv[1:]))
