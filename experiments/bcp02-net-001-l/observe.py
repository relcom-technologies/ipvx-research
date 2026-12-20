"""Read-only, bounded preflight on an owner-approved isolated Linux stand.

Run with -I -B. The operator supplies a separately checked fresh beacon root
and a Helios process bound to the approved loopback endpoint. No transactions.
"""
import argparse
import json
from hashlib import sha256
from pathlib import Path
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parents[1]), str(HERE)]

from adapters.bcp02.codec import execution_header, hexdata, hx
from adapters.bcp02.store import Store
from bcp.wire import Reject, require
from lightclient.bcp02.light import LoopbackEndpoint, LoopbackHTTP
from reader import REG, REG_DIGEST, PROBE_SECONDS, recheck_deployment, run6_binding


def bootstrap(transport, behind):
    block, = transport.batch([("eth_getBlockByNumber", ["finalized", False])], 3.0)
    head, _ = execution_header(block)
    number = head.number - behind
    require(number > 0, "STATE_UNAVAILABLE")
    block, = transport.batch([("eth_getBlockByNumber", [hex(number), False])], 3.0)
    point, _ = execution_header(block)
    require(point.number == number, "STATE_UNAVAILABLE")
    return point


def observe(checkpoint, binary_digest, *, emit, clock_trusted, wall=time.time,
            monotonic=time.monotonic, sleep=time.sleep, seconds=2100, windows=4, diagnostic=None):
    """Sample all ready intervals, one mandatory runtime check per opening.

    RPC not listening during startup is reported separately. Once reachable,
    a failed probe or read terminates the series. No read can be retried.
    Count a window only after a later busy sample confirms its closure.
    """
    require(clock_trusted is True and type(seconds) is int and 1 <= seconds <= 2100
            and type(windows) is int and 1 <= windows <= 4, "TIME_UNTRUSTED")
    raw = (REG / "protocol.json").read_bytes()
    require(sha256(raw).hexdigest() == REG_DIGEST, "STATE_UNAVAILABLE")
    config = json.loads(raw)["helios"]
    transport = LoopbackHTTP(LoopbackEndpoint(config["endpoint"]))
    start, epoch = monotonic(), wall()
    ready = reached = False
    closed = 0
    store = None
    try:
        while monotonic() - start < seconds:
            at = monotonic()
            utc = int(wall())
            elapsed = at - start
            require(abs(elapsed - (utc - epoch)) <= 5, "TIME_UNTRUSTED")
            # Keep a sample just inside the open interval below the limit.
            tick = {"elapsed_ms": int(elapsed * 1000), "utc": utc}
            try:
                status, = transport.batch([("eth_syncing", [])], 3.0)
            except Reject as err:
                if reached or elapsed >= 120 or err.code != "STATE_UNAVAILABLE":
                    if err.code == "STATE_UNAVAILABLE":
                        emit(dict(tick, event="probe_failed", cause="rpc"))
                    raise
                emit(dict(tick, event="starting"))
            else:
                reached = True
                if status is not False and not (type(status) is dict and bool(status)):
                    emit(dict(tick, event="probe_failed", cause="invalid_status"))
                    raise Reject("STATE_UNAVAILABLE")
                if monotonic()-start >= seconds:
                    break
                available = status is False
                emit(dict(tick, event="probe", ready=available))
                if available and not ready:
                    if store is None:
                        initial = transport
                        if diagnostic is not None:
                            from diagnostics import TimedLoopback
                            diagnostic(dict(event="bootstrap_start", window=1,
                                            elapsed_ms=tick["elapsed_ms"]))
                            initial = TimedLoopback(LoopbackEndpoint(config["endpoint"]),
                                                    diagnostic, monotonic=monotonic)
                        anchor = bootstrap(initial, config["bootstrap_blocks_behind_head"])
                        binding = run6_binding(checkpoint=checkpoint, bootstrap=anchor,
                                               binary_sha256=binary_digest)
                        store = Store(":memory:", binding.fingerprint)
                    if monotonic()-start >= seconds:
                        break
                    if diagnostic is not None:
                        diagnostic(dict(event="read_start", window=closed+1, elapsed_ms=tick["elapsed_ms"]))
                    cp = recheck_deployment(binding, store, clock_trusted=clock_trusted, now=wall,
                                            diagnostic=diagnostic)
                    end = int(wall())
                    emit(dict(event="verified", window=closed+1, utc=end, block=cp.number,
                              block_hash=hx(cp.block_hash), state_root=hx(cp.state_root),
                              header_time=cp.timestamp, age=end-cp.timestamp, profile=hx(binding.profile),
                              binding=hx(binding.fingerprint), bootstrap_block=anchor.number,
                              elapsed_ms=int((monotonic()-start)*1000)))
                if ready and not available:
                    closed += 1
                    if closed == windows:
                        return closed
                ready = available
            sleep(max(0, min(PROBE_SECONDS - (monotonic() - at), seconds - (monotonic() - start))))
        return closed
    finally:
        if store is not None:
            store.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checkpoint", required=True, help="fresh root agreed by the two checkpoint sources")
    parser.add_argument("--helios-binary", type=Path, required=True)
    parser.add_argument("--diagnostic", action="store_true", help="emit sanitized read stages on stderr")
    parser.add_argument("--clock-synchronized", action="store_true", required=True)
    args = parser.parse_args()
    def emit(row):
        print(json.dumps(row, separators=(",", ":")), flush=True)
    try:
        checkpoint = hexdata(args.checkpoint, 32)
        binary_digest = sha256(args.helios_binary.read_bytes()).digest()
        emit(dict(event="start", checkpoint=hx(checkpoint), binary=binary_digest.hex(),
                  mode="read-only-preflight", transactions=0, utc=int(time.time())))
        def stages(row):
            print(json.dumps(row, separators=(",", ":")), file=sys.stderr, flush=True)
        count = observe(checkpoint, binary_digest, emit=emit, clock_trusted=args.clock_synchronized,
                        diagnostic=stages if args.diagnostic else None)
        if count != 4:
            emit(dict(event="cutoff", closed_windows=count, utc=int(time.time())))
            return 2
        emit(dict(event="end", verified_windows=count, utc=int(time.time())))
        return 0
    except Reject as error:
        emit(dict(event="stopped", reason=error.code, utc=int(time.time())))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
