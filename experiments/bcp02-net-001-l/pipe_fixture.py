"""Child reader for the offline tests. Only synthetic LC transport is available."""
import json
import sys
import time
from types import SimpleNamespace
from unittest.mock import patch

from adapters.bcp02.binding import Selection
from adapters.bcp02.store import Store
from bcp.wire import Reject
from integration.bcp02.journal import BoundJournal
from integration.bcp02.runtime import AdapterCore
from integration.bcp02.tests.cycle_fixture import mac
from lightclient.bcp02.light import LightAdapter, LoopbackHTTP
from snapshots import SnapshotPort
from state_pipe import PipePort, Publisher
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


def peer(fd):
    """Run a single core with only its read end and the local public pins."""
    config = json.loads(sys.stdin.readline())
    binding = SimpleNamespace(profile=bytes.fromhex(config["profile"]),
                              fingerprint=bytes.fromhex(config["binding"]))
    scope = Selection(config["nfts"], tuple(map(bytes.fromhex, config["edges"])),
                      tuple(map(bytes.fromhex, config["connections"])))
    now, elapsed = 0, 0
    port = PipePort(fd, bytes.fromhex(config["public"]), binding, scope,
                    wall=lambda: now, monotonic=lambda: elapsed)
    nft = config["local_nft"]
    journal = BoundJournal(":memory:", binding.profile, nft)
    try:
        core = AdapterCore(port, journal, scope, nft, mac(nft))
        print("ready", flush=True)
        for line in sys.stdin:
            now, elapsed = json.loads(line)
            try:
                core.state(now=now, monotonic=time.monotonic(), clock_trusted=True)
                result = "ACCEPT"
            except Reject as err:
                result = err.code
            # Distinguish a decoded record from a checkpoint the core could
            # actually use and commit. Neither value is a new trust input.
            decoded = port._latest
            committed = journal.saved_checkpoint()
            print(json.dumps([result, decoded.checkpoint.number if decoded else None,
                              committed.number if committed else None]), flush=True)
    finally:
        journal.close()


if __name__ == "__main__":
    with patch("socket.socket.connect", side_effect=AssertionError("network forbidden")):
        if sys.argv[1] == "--peer":
            peer(int(sys.argv[2]))
        else:
            main()
