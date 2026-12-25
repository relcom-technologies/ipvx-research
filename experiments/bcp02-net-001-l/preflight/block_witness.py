"""One explicitly authorized read-only witness measurement on the dedicated BCP VM."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(HERE.parents[1]), str(HERE)]

from adapters.bcp02.codec import execution_header, hx, quantity
from bcp.wire import Reject, require
from lightclient.bcp02.light import LoopbackEndpoint, LoopbackHTTP
from preflight import beacon, bundle_contract, fetch, launch, series
from witness import WitnessHTTP, convert, header_fields


def measure(status_rpc, witness_rpc, *, now=time.time, tick=time.monotonic, stage):
    start = tick()
    identity, version = status_rpc.batch([("eth_chainId", []), ("web3_clientVersion", [])], 5)
    require(quantity(identity) == 11155111 and version == "helios-0.12.0", "STATE_UNAVAILABLE")
    tip, = status_rpc.batch([("eth_getBlockByNumber", ["finalized", False])], 12)
    head, _ = execution_header(tip)
    by_hash, = status_rpc.batch([("eth_getBlockByHash", [hx(head.block_hash), False])], 12)
    require(execution_header(by_hash) == execution_header(tip), "STATE_UNAVAILABLE")
    stage("finalized_head", number=head.number, age_s=int(now())-head.timestamp)
    headers = []
    expected, newer = head.block_hash, head.timestamp + 1
    block = tip
    for depth in range(513):
        point, parent = execution_header(block)
        require(point.number == head.number-depth and point.block_hash == expected
                and 0 < point.timestamp < newer and -5 <= int(now())-point.timestamp <= 1800,
                "STATE_UNAVAILABLE")
        headers.append(header_fields(block))
        hashes = block["transactions"]
        require(type(hashes) is list and len(hashes) <= 65536, "STATE_UNAVAILABLE")
        if hashes:
            break
        require(depth < 512 and point.number > 1, "STATE_UNAVAILABLE")
        expected, newer = parent, point.timestamp
        block, = witness_rpc.batch([("eth_getBlockByNumber", [hex(point.number-1), False])], 12)
    stage("header_encoding", descendants=depth)
    raw_headers = convert(dict(headers=headers), 20)
    stage("block_content_read", number=point.number)
    full, = witness_rpc.batch([("eth_getBlockByNumber", [hex(point.number), True])], 20)
    require(execution_header(full) == (point, parent), "STATE_UNAVAILABLE")
    require(hashes == [row["hash"] for row in full["transactions"]], "STATE_UNAVAILABLE")
    stage("block_receipts_read", transactions=len(hashes))
    receipts, = witness_rpc.batch([("eth_getBlockReceipts", [hex(point.number)])], 20)
    stage("root_reconstruction")
    picks = sorted({0, len(hashes)-1})
    targets = [dict(index=i, hash=hashes[i]) for i in picks]
    paths = convert(dict(block=full, receipts=receipts, targets=targets), 90)
    require([p["index"] for p in paths] == picks and all(p["header"] == raw_headers[-1] for p in paths)
            and paths[0]["previous"] is None and (len(picks) == 1 or paths[-1]["previous"] is not None)
            and int(now()) - point.timestamp <= 1800, "STATE_UNAVAILABLE")
    return dict(block=point.number, block_hash=hx(point.block_hash), timestamp=point.timestamp,
                finalized_height=head.number, finalized_hash=hx(head.block_hash), descendants=depth,
                transactions=len(hashes), receipts=len(receipts), proven_indices=picks,
                transactions_root=full["transactionsRoot"], receipts_root=full["receiptsRoot"],
                elapsed_ms=int((tick()-start)*1000), submitted_transactions=0)


def serve(binary):
    def stage(name, **details):
        print(json.dumps(dict(stage=name, utc=int(time.time()), **details), sort_keys=True), flush=True)

    try:
        protocol, record = launch.references()
        config = protocol["helios"]
        contract = bundle_contract.verify(bundle_contract.SHA256, protocol)
        checked = launch.check(binary)
        stage("executable", binary_sha256=checked["binary_sha256"], checkpoint_contract=contract)
        if convert(dict(headers=[]), 15) != []:
            raise series.Stop("local_decoder")
        stage("decoder_loaded")
        series.free_port()
        candidate = beacon.assess_bundle(fetch.get(0), fetch.get(1), record["checkpoint"], int(time.time()))
        if candidate["stage"] != "checkpoint_agreement":
            stage("stopped", reason=candidate["reason"])
            return 2
        stage("checkpoint_agreement", root=candidate["root"])
        endpoint = LoopbackEndpoint(config["endpoint"])
        rpc = LoopbackHTTP(endpoint)
        with series.session(binary, record["helios_binary_sha256"], config, candidate["root"], stage) as child:
            # Wait for the process to bind its own loopback listener without
            # issuing a failed RPC. After listening, any RPC error ends the run.
            deadline = time.monotonic() + 1800
            started = time.monotonic()
            while time.monotonic() < deadline:
                require(child.poll() is None, "STATE_UNAVAILABLE")
                with open("/proc/net/tcp", encoding="ascii") as sockets:
                    bound = any(x.split()[1:4:2] == ["0100007F:2161","0A"] for x in sockets)
                if bound:
                    status, = rpc.batch([("eth_syncing", [])], 5)
                    if status is False:
                        break
                    require(type(status) is dict and bool(status), "STATE_UNAVAILABLE")
                time.sleep(2)
            else:
                raise series.Stop("ready_timeout")
            stage("ready", elapsed_ms=int((time.monotonic()-started)*1000))
            report = measure(rpc, WitnessHTTP(endpoint), stage=stage)
        stage("completed", **report)
        return 0
    except (series.Stop, launch.Refused) as exc:
        stage("stopped", reason=str(exc))
    except fetch.SourceError as exc:
        stage("stopped", reason=exc.reason)
    except Reject as exc:
        stage("stopped", reason=exc.code)
    except (TypeError, ValueError, KeyError, OSError, subprocess.SubprocessError):
        stage("stopped", reason="invalid_or_unavailable_data")
    return 2


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--approved-read-only", required=True, action="store_true")
    parser.add_argument("--clock-synchronized", required=True, action="store_true")
    parser.add_argument("--helios-binary", type=Path, required=True)
    args = parser.parse_args()
    if sys.platform != "linux" or not sys.flags.isolated or os.geteuid() == 0:
        sys.exit(2)
    sys.exit(serve(args.helios_binary))
