"""Offline NET-001-L publication boundaries with injected elapsed time.

Use the public A/R/B contract views and synthetic execution headers from the
existing tests. Exercise one reader, three signed pipes and one shared marker
in a single process. Times are test inputs, never measured network latency.
"""
from contextlib import ExitStack, closing, contextmanager
from dataclasses import replace
import json
import math
import os
import socket
from types import SimpleNamespace
from unittest.mock import patch

from adapters.bcp02.binding import Selection
from adapters.bcp02.codec import SIGNATURES, calldata
from adapters.bcp02.store import Store
from bcp.wire import Reject
from freshness import SECOND
from integration.bcp02.tests.cycle_fixture import Chain
from lightclient.bcp02.light import LightAdapter, LoopbackHTTP
from lightclient.bcp02.tests.test_light import LightChain
from snapshots import SnapshotPort
from state_pipe import PipePort, Publisher, publication_fds


GETTERS = {calldata(name): name for name in SIGNATURES}


def operation(request):
    if request["method"] == "eth_call":
        return GETTERS[request["params"][0]["data"][:10]]
    return request["method"]


class Fixture:
    def __init__(self, age, delay, registry=None):
        if registry is None:
            self.chain, self.registry = LightChain(), Chain()
        else:
            # One local EVM capture can supply all four cumulative states.
            self.chain = self.registry = registry
        self.head = self.chain.points[self.chain.head]
        self.epoch = self.head.timestamp + age
        self.tick, self.remaining = 0, delay
        self.batches = []

    def monotonic(self):
        # ClockFence floors the binary float to nanoseconds. Select the lower
        # representable instant in the requested bin, including 6 s + 1 ns.
        value = self.tick / SECOND
        n, d = value.as_integer_ratio()
        return math.nextafter(value, math.inf) if n * SECOND < self.tick * d else value

    def wall(self):
        return self.epoch + self.tick // SECOND

    def exchange(self, transport, method, path, body, timeout):
        requests = json.loads(body)
        self.batches.append([operation(q) for q in requests])
        # Distribute the requested delay over successful responses including
        # the initial probe. No individual exchange reaches its RPC timeout.
        delay = min(SECOND, self.remaining)
        if delay >= timeout * SECOND:
            raise AssertionError("fixture exceeded an RPC timeout")
        self.tick += delay
        self.remaining -= delay
        contract = all(q["method"] in ("eth_call", "eth_getCode") for q in requests)
        respond = self.registry.exchange if contract else self.chain.light_exchange
        return respond(transport, method, path, body, timeout)

    def read(self, port):
        try:
            bundle = port.read(self.scope, now=self.wall(), clock_trusted=True)
        except Reject as err:
            return err.code
        if (bundle.request_count or bundle.view.packet != bundle.view.latest
                or bundle.view.latest.checkpoint != self.head):
            raise AssertionError("wrong local view")
        return "ACCEPT"


@contextmanager
def bench(*, full=True, age=800, delay=0, registry=None, registry_run=None):
    """Run the pinned adapter with its normal request budgets and an in-memory store."""
    lab = Fixture(age, delay, registry)
    binding = replace(lab.chain.light, addresses=lab.registry.binding.addresses,
                      runtime_hashes=lab.registry.binding.runtime_hashes)
    lab.scope = lab.registry.selection if full else Selection()
    if registry_run is not None:
        binding = registry_run.binding
        lab.scope = registry_run.selection
    clocks = dict(wall=lab.wall, monotonic=lab.monotonic)
    with ExitStack() as stack:
        stack.enter_context(patch.object(socket.socket, "connect", side_effect=AssertionError("network")))
        stack.enter_context(patch.object(LoopbackHTTP, "_exchange",
                                         lambda transport, *args: lab.exchange(transport, *args)))
        # The adapter's own elapsed-time checks must see the same simulated delays.
        for module in ("adapters.bcp02.reader", "lightclient.bcp02.light"):
            stack.enter_context(patch(module+".time", SimpleNamespace(monotonic=lab.monotonic)))
        lab.store = stack.enter_context(closing(Store(":memory:", binding.fingerprint)))
        lab.adapter = LightAdapter(binding, lab.store)
        lab.source = SnapshotPort(lab.adapter, lab.scope, registry_run=registry_run, **clocks)
        if full:
            writer, markers = stack.enter_context(publication_fds())
            pipes = {}
            for name in ("A", "R", "B"):
                pipes[name] = os.pipe()
                for fd in pipes[name]:
                    stack.callback(os.close, fd)
            lab.sender = Publisher(lab.source, [w for _, w in pipes.values()],
                                   publication=writer)
            expiry = registry_run.not_after if registry_run is not None else None
            lab.ports = {name: PipePort(pipes[name][0], lab.sender.public, binding, lab.scope,
                                        publication=marker, not_after=expiry, **clocks)
                         for name, marker in zip(pipes, markers, strict=True)}
        yield lab


def workload(full):
    """Separate the outer probe from the adapter's own JSON-RPC requests."""
    with bench(full=full) as lab:
        if lab.source.poll(clock_trusted=True) != lab.head:
            raise AssertionError("no selection")
        probe, *batches = lab.batches
        return dict(probe=probe, adapter_requests=lab.adapter._requests, batches=batches)


def trial(*, rpc_ns=0, marker_ns=0, use_ns=0, age=800):
    """Delays are sequential. No second poll occurs during this trial."""
    with bench(age=age, delay=rpc_ns) as lab:
        write = os.pwrite

        def commit(*args):
            lab.tick += marker_ns
            return write(*args)

        with patch.object(os, "pwrite", commit):
            try:
                point = lab.sender.poll(clock_trusted=True)
                if point != lab.head:
                    raise AssertionError("wrong publication")
                published = "ACCEPT"
            except Reject as err:
                published = err.code
        if lab.remaining or lab.tick != rpc_ns + marker_ns:
            raise AssertionError("incomplete delay schedule")
        lab.tick += use_ns
        before = len(lab.batches)
        source = lab.read(lab.source)
        pipes = {name: lab.read(port) for name, port in lab.ports.items()}
        if len(lab.batches) != before:
            raise AssertionError("reader initiated RPC")
        saved = lab.store.get()
        return dict(rpc_ns=rpc_ns, marker_ns=marker_ns, use_ns=use_ns, initial_age_s=age,
                    adapter_saved=saved is not None and saved.execution == lab.head,
                    publisher=published, snapshot=source, pipes=pipes)


def report():
    cases = [trial(rpc_ns=t) for t in (0, 5*SECOND, 6*SECOND, 6*SECOND+1)]
    cases += [trial(rpc_ns=5*SECOND, marker_ns=SECOND+1),
              trial(rpc_ns=5*SECOND, use_ns=SECOND+1),
              trial(age=1795, use_ns=5*SECOND), trial(age=1795, use_ns=6*SECOND)]
    return dict(scope="NET-001-L offline, synthetic times, no network",
                empty=workload(False), full=workload(True), cases=cases)


if __name__ == "__main__":
    print(json.dumps(report(), indent=2))
