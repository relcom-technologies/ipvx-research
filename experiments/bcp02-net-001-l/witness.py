"""Collect one NET-001-L stage from the operator's pinned loopback light client."""
from contextlib import contextmanager
import math
from pathlib import Path
import subprocess
import time

from adapters.bcp02.codec import execution_header, hx
from adapters.bcp02.rpc import strict_json
from bcp.wire import Checkpoint, Reject, require
from lightclient.bcp02.light import LightBinding, LoopbackHTTP
from review import encode
ROOT = Path(__file__).resolve().parents[2]

LIMIT = 16 * 1024 * 1024
HEADER_KEYS = """hash parentHash sha3Uncles miner stateRoot transactionsRoot receiptsRoot
logsBloom difficulty number gasLimit gasUsed timestamp extraData mixHash nonce baseFeePerGas
withdrawalsRoot blobGasUsed excessBlobGas parentBeaconBlockRoot requestsHash blockAccessListHash
slotNumber""".split()


class WitnessHTTP(LoopbackHTTP):
    """Only these two reads, always to the LightBinding's loopback endpoint."""
    def batch(self, calls, timeout):
        require(len(calls) == 1, "STATE_UNAVAILABLE")
        method, params = calls[0]
        require(method in ("eth_getBlockByNumber", "eth_getBlockReceipts"), "STATE_UNAVAILABLE")
        self._id += 1
        body = encode([dict(jsonrpc="2.0", id=self._id, method=method, params=params)])
        reply = self._exchange("POST", "/", body, timeout)
        require(type(reply) is list and len(reply) == 1, "STATE_UNAVAILABLE")
        row = reply[0]
        require(type(row) is dict and row.get("jsonrpc") == "2.0" and type(row.get("id")) is int
                and row["id"] == self._id and "error" not in row and "result" in row, "STATE_UNAVAILABLE")
        return [row["result"]]


def convert(request, timeout):
    result = subprocess.run(
        ["node", "--max-old-space-size=160", "--import", "./contracts/bcp02/test/offline.mjs",
         "experiments/bcp02-net-001-l/witness.mjs"], cwd=ROOT, input=encode(request),
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout, check=True)
    require(len(result.stdout) <= LIMIT, "STATE_UNAVAILABLE")
    return strict_json(result.stdout)


def header_fields(block):
    fields = {k: block[k] for k in HEADER_KEYS if k in block}
    require(all(v is None or (type(v) is str and len(v) <= 514) for v in fields.values()),
            "STATE_UNAVAILABLE")
    return fields


@contextmanager
def closed():
    """Any malformed reply, local failure or missed deadline withholds the result."""
    try:
        yield
    except (OSError, subprocess.SubprocessError, KeyError, TypeError, ValueError, RecursionError):
        raise Reject("STATE_UNAVAILABLE") from None


def session(binding, head, timeout, transport):
    require(type(binding) is LightBinding and type(head) is Checkpoint, "STATE_UNAVAILABLE")
    require(type(timeout) in (float, int) and 0 < timeout and math.isfinite(timeout), "STATE_UNAVAILABLE")
    head.encode()
    deadline = time.monotonic() + timeout

    def remaining():
        seconds = deadline - time.monotonic()
        require(seconds > 0, "STATE_UNAVAILABLE")
        return seconds

    rpc = WitnessHTTP(binding.endpoint) if transport is None else transport

    def read(method, params):
        result, = rpc.batch([(method, params)], remaining())
        return result

    return read, remaining


def walk(read, remaining, head, locations, cache):
    """Follow parent links from head to the first call. Only target blocks need full transactions.

    cache holds each block under its own hash as soon as it is read. An entry is used
    only where that hash is the next parent and the same calls are requested.
    """
    grouped = {}
    last = (-1, -1)
    for height, block_hash, index, submitted in locations:
        require(type(height) is int and 0 < height <= head.number
                and head.number - height <= 512 and type(index) is int
                and 0 <= index < 65536 and (height, index) > last, "STATE_UNAVAILABLE")
        require(all(type(s) is bytes and len(s) == 32 for s in (block_hash, submitted)),
                "STATE_UNAVAILABLE")
        grouped.setdefault(height, []).append((block_hash, dict(index=index, hash=hx(submitted))))
        last = (height, index)

    blocks = {}
    headers = []
    expected = head.block_hash
    newer = head.timestamp + 1
    path_size = 0
    for height in range(head.number, min(grouped)-1, -1):
        targets = grouped.get(height, ())
        wanted = [t for _, t in targets]
        fields, known, paths = cache.get(expected, (None, None, None))
        block = None
        if fields is None or (wanted and known != wanted):
            block = read("eth_getBlockByNumber", [hex(height), bool(targets)])
            fields, known, paths = header_fields(block), [], None
        point, parent = execution_header(fields)
        require(point.number == height and point.block_hash == expected and 0 < point.timestamp < newer
                and (height != head.number or point == head), "STATE_UNAVAILABLE")
        if targets:
            require(all(address == point.block_hash for address, _ in targets), "STATE_UNAVAILABLE")
            if block is not None:
                receipts = read("eth_getBlockReceipts", [hex(height)])
                paths = convert(dict(block=block, receipts=receipts, targets=wanted), remaining())
                require(type(paths) is list and len(paths) == len(targets), "STATE_UNAVAILABLE")
                known = wanted
            path_size += len(encode(paths))
            require(path_size <= LIMIT, "STATE_UNAVAILABLE")
            blocks[height] = paths
        cache[expected] = fields, known, paths
        headers.append(fields)
        expected, newer = parent, point.timestamp
    return headers, blocks


def prefetch(binding, head, locations, *, cache, timeout, transport=None):
    """Read ahead below any later block while the stage still waits for finality.

    This proves nothing. Blocks read before the deadline stay in cache, so the next
    light-client window continues there. collect_stage repeats every check.
    """
    read, remaining = session(binding, head, timeout, transport)
    with closed():
        walk(read, remaining, head, locations, cache)


def collect_stage(binding, checkpoint, locations, *, previous=b"[]", timeout, transport=None, cache=None):
    """Return proof bytes for RegistryRun.supply. Caller supplies an independently
    checked candidate and (height, block hash, index, submitted hash) for each call.
    Previous stages keep their original checkpoints; the normal audit rechecks them.
    """
    read, remaining = session(binding, checkpoint, timeout, transport)
    cache = {} if cache is None else cache
    with closed():
        require(type(previous) is bytes and 0 < len(previous) <= LIMIT, "STATE_UNAVAILABLE")
        prefix = strict_json(previous)
        require(type(prefix) is list and len(prefix) in (0, 21, 22, 23), "STATE_UNAVAILABLE")
        require(type(locations) in (list, tuple) and len(locations) == (1 if prefix else 21),
                "STATE_UNAVAILABLE")
        headers, blocks = walk(read, remaining, checkpoint, locations, cache)

        # Validate the canonical encoding/hash of every header, including the
        # intervening blocks without registry calls. Emit in original call order.
        try:
            raw = convert(dict(headers=headers), remaining())
        except subprocess.CalledProcessError:
            cache.clear()  # never let one bad reply block every later window
            raise
        require(len(raw) == len(headers), "STATE_UNAVAILABLE")
        size = len(previous)
        for height, paths in sorted(blocks.items()):
            depth = checkpoint.number - height
            for path in paths:
                require(path["header"] == raw[depth], "STATE_UNAVAILABLE")
                path = dict(path, descendants=raw[:depth][::-1])
                size += len(encode(path)) + 1
                require(size <= LIMIT, "STATE_UNAVAILABLE")
                prefix.append(path)
        result = encode(prefix)
        require(len(result) <= LIMIT, "STATE_UNAVAILABLE")
        remaining()
        return result
