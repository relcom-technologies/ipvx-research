"""Child reader for the offline tests. Only synthetic LC transport is available."""
import json
import sys
from unittest.mock import patch

from adapters.bcp02.store import Store
from bcp.wire import Reject
from lightclient.bcp02.light import LightAdapter, LoopbackHTTP
from snapshots import SnapshotPort
from state_pipe import Publisher
from test_cycle_l import Registry


def main():
    chain = Registry(json.loads(sys.stdin.readline()))
    outputs = [int(arg) for arg in sys.argv[1:]]
    store = Store(":memory:", chain.binding.fingerprint)
    try:
        # stdin and stdout schedule this synthetic test. Each inherited
        # output is a separate one-way pipe carrying only state records.
        when, elapsed = 0, 0
        port = SnapshotPort(LightAdapter(chain.binding, store), chain.selection,
                            wall=lambda: when, monotonic=lambda: elapsed)
        sender = Publisher(port, outputs)
        print(sender.public.hex(), flush=True)
        transport = patch.object(LoopbackHTTP, "_exchange", lambda conn, *args: chain.exchange(conn, *args))
        with transport:
            for line in sys.stdin:
                when, elapsed, head, syncing, outage = json.loads(line)
                chain.head = head
                chain.syncing = {"currentBlock": "0x1"} if syncing else False
                try:
                    cp = sender.poll(clock_trusted=True, barrier=outage)
                except Reject as err:
                    print(err.code, flush=True)
                    return
                print(cp.encode().hex(), flush=True)
    finally:
        store.close()


if __name__ == "__main__":
    with patch("socket.socket.connect", side_effect=AssertionError("network forbidden")):
        main()
