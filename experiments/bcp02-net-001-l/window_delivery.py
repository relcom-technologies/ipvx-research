"""Offline NET-001-L delivery at archived probe times. No live chain or network.

Only the sample times and the outcome of the fourth opening are historical.
The complete selection, processing costs, transfers and clocks are synthetic.
"""
from contextlib import closing
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from adapters.bcp02.codec import hx
from bcp.wire import Reject
from cadence import check, summarize, unique
from integration.bcp02.journal import BoundJournal
from integration.bcp02.runtime import AdapterCore
from integration.bcp02.tests.cycle_fixture import Harness, encryption, h, mac
from publication_budget import SECOND, bench
from reader import HERE
from state_pipe import LIFETIME_NS


TRACE = HERE / "preflight" / "windows.jsonl"
DIGEST = "dc3ac01124fb5ffc12721edac3904ba153d018de19ac5411c16d887d04d63b94"
MS = SECOND // 1000
NODES = {"A": 1, "R": 3, "B": 2}
DENIED = "STATE_UNAVAILABLE"


def archive():
    # Authenticate the exact bytes that are parsed. No second open of the trace.
    raw = TRACE.read_bytes()
    check(sha256(raw).hexdigest() == DIGEST, "wrong archived trace")
    rows = [json.loads(line, object_pairs_hook=unique) for line in raw.splitlines()]
    result = json.loads(TRACE.with_name("result.json").read_bytes(), object_pairs_hook=unique)
    check(result["trace_sha256"] == DIGEST and result["derived"] == summarize(rows),
          "inconsistent archive")
    check(result["net_001_l"] == "NOT_RUN" and rows[-1]["reason"] == DENIED, "wrong outcome")
    probes = [row for row in rows if row["event"] == "probe"]
    verified = [row for row in rows if row["event"] == "verified"]
    windows = []
    for i, point in enumerate(verified):
        start = result["derived"]["windows"][i]["first_ready_ms"]
        next_ms = next(p["elapsed_ms"] for p in probes if p["elapsed_ms"] > start)
        elapsed = point["elapsed_ms"] - start
        windows.append(dict(window=i+1, first_ready_ms=start, observed_elapsed_ms=elapsed,
                            age_s=point["age"], next_probe_ms=next_ms,
                            until_next_probe_ms=next_ms-start-elapsed,
                            until_lease_limit_ms=LIFETIME_NS//MS-elapsed))
    return probes, verified, windows


def configure(lab, verified):
    # Reuse the observed height and timestamp differences. Never bind invented
    # state or keys to the real hashes. Each local block has the same policies.
    base = lab.chain.points[0]
    points = [base]
    for i, row in enumerate(verified):
        cp = replace(base, number=base.number+64+row["block"]-verified[0]["block"],
                     timestamp=base.timestamp+768+row["header_time"]-verified[0]["header_time"],
                     block_hash=h(f"delivery block {i}"), state_root=h(f"delivery state {i}"))
        points.append(cp)
        lab.chain.el[hx(cp.block_hash)] = dict(
            number=hex(cp.number), hash=hx(cp.block_hash), stateRoot=hx(cp.state_root),
            timestamp=hex(cp.timestamp), parentHash=hx(h(f"synthetic parent {i}")))
    lab.chain.points = lab.registry.points = points
    if lab.chain is not lab.registry:
        lab.registry.later_state = "active"
    lab.registry.binding = lab.adapter.binding
    lab.head = points[1]
    lab.epoch = lab.head.timestamp + verified[0]["age"] - verified[0]["elapsed_ms"]//1000


class Traffic(Harness):
    """Three in-memory AdapterCores see only the signed ports, never an RPC client."""

    def __init__(self, lab):
        self.lab = lab
        super().__init__(".")

    def open_node(self, n):
        self.chain = self.lab.registry
        name = next(k for k, v in NODES.items() if v == n)
        journal = self.journals[n] = BoundJournal(":memory:", self.chain.binding.profile, n)
        self.nodes[n] = AdapterCore(self.lab.ports[name], journal, self.chain.selection,
                                    n, mac(n), decryption_key=encryption(n))

    def clock(self):
        return dict(now=self.lab.wall(), monotonic=self.lab.monotonic(), clock_trusted=True)

    def transfer(self, number):
        self.now = self.lab.wall()
        start = len(self.trace)
        self.connect()
        route = self.advertise()
        check(route.fields["path"] == (3, 2), "unexpected route")
        payload = f"synthetic delivery {number}".encode()
        data = self.data(plaintext=payload, message=h(f"window {number}"))
        check(data.fields["checkpoint"] == self.lab.head, "wrong packet checkpoint")
        received = self.deliver(data)
        check(received.plaintext == payload and received.disposition == "NEW", "delivery")
        receipt = self.return_response(self.response(data, 6), "RECEIPT")
        check(receipt.disposition == "RECEIPT", "receipt")
        return dict(frames=len(self.trace)-start, data=received.disposition,
                    receipt=receipt.disposition, plaintext_checked=True)


def denied(fn):
    try:
        fn()
    except Reject as err:
        check(err.code == DENIED, "unexpected refusal")
        return err.code
    raise AssertionError("admitted old state")


def consume(lab):
    return {name: lab.read(port) for name, port in lab.ports.items()}


def replay():
    probes, verified, windows = archive()
    openings = {w["first_ready_ms"]: w for w in windows}
    with bench() as lab:
        configure(lab, verified)
        with closing(Traffic(lab)) as traffic, patch(
                "integration.bcp02.runtime.time", SimpleNamespace(monotonic=lab.monotonic)):
            published = waiting = 0
            for probe in probes:
                ms = probe["elapsed_ms"]
                lab.tick = ms * MS
                lab.chain.syncing = False if probe["ready"] else {"busy": True}
                lab.batches.clear()
                if probe is probes[-1]:
                    # The error's internal stage and elapsed duration were not
                    # recorded. Inject just the outcome at the adapter boundary.
                    with patch.object(lab.adapter, "read", side_effect=Reject(DENIED)) as failed:
                        status = denied(lambda: lab.sender.poll(clock_trusted=True))
                        failed.assert_called_once()
                    check(lab.batches == [["eth_syncing"]], "unexpected final probe")
                    errors = {name: denied(lambda: traffic.state(n)) for name, n in NODES.items()}
                    offered = denied(lambda: traffic.data(message=h("after failure")))
                    check(lab.read(lab.source) == DENIED and lab.sender._sequence == published+1,
                          "failure not terminal")
                    check(all(j.saved_checkpoint() == lab.head for j in traffic.journals.values()),
                          "saved checkpoint changed")
                    failure = dict(first_ready_ms=ms, elapsed_ms=None, publisher=status,
                                   cores=errors, prepare_data=offered)
                    break
                window = openings.get(ms)
                if window:
                    lab.chain.head = window["window"]
                    lab.head = lab.chain.points[lab.chain.head]
                    # The archived aggregate is a synthetic cost input. We
                    # have no breakdown by RPC, nor any timing for 20 extra calls.
                    lab.remaining = window["observed_elapsed_ms"] * MS
                point = lab.sender.poll(clock_trusted=True)
                check(lab.batches[0] == ["eth_syncing"], "missing outer probe")
                batches = lab.batches[1:]
                if window:
                    check(lab.tick == verified[window["window"]-1]["elapsed_ms"] * MS
                          and lab.wall()-lab.head.timestamp == window["age_s"], "timing")
                    requests = sum(map(len, batches))
                    check(len(batches) == 13 and lab.adapter._requests == requests == 32, "full read")
                    window.update(adapter_requests=requests, adapter_batches=len(batches))
                else:
                    check(not batches, "unexpected extra read")
                if point is None:
                    check(not published and not probe["ready"], "lost publication")
                    waiting += 1
                    continue
                published += 1
                check(point == lab.head and lab.sender._sequence == published, "wrong publication")
                for name, n in NODES.items():
                    view = traffic.state(n)
                    port = lab.ports[name]
                    check(view.latest.checkpoint == point and port._sequence == published
                          and port._tick == ms * MS, "receiver lag")
                if window:
                    window["transfer"] = traffic.transfer(window["window"])
                check(lab.batches[1:] == batches, "consumer issued RPC")
            return dict(probes=len(probes), before_first_ready=waiting,
                        publications=published, accepted_by_each=published,
                        windows=windows, fourth=failure)


def selected_cost(window, extra_ns):
    """Charge extra time only to the five batches absent from deployment checks.

    A single writer cannot start another poll before this one returns. Model
    a delayed next poll here. The on-schedule alternative is checked separately.
    """
    with bench(age=window["age_s"], delay=window["observed_elapsed_ms"]*MS) as lab:
        original = lab.registry.exchange
        charged = []
        unit, remainder = divmod(extra_ns, 5)

        def exchange(*args):
            name = lab.batches[-1][0]
            if name in ("edge", "connection", "node", "ownerOf", "allowsEdge"):
                cost = unit + int(len(charged) < remainder)
                check(cost < args[-1]*SECOND, "individual timeout")
                lab.tick += cost
                charged.append(cost)
            return original(*args)

        with patch.object(lab.registry, "exchange", exchange):
            try:
                lab.sender.poll(clock_trusted=True)
                publication = "ACCEPT"
            except Reject as err:
                publication = err.code
        check(len(charged) == 5 and sum(charged) == extra_ns and
              lab.tick == window["observed_elapsed_ms"]*MS+extra_ns, "wrong cost")
        states = consume(lab)
        check(set(states.values()) == {publication}, "inconsistent immediate use")
        return publication


def first_use(window, at):
    """No intervening poll. Only the six-second lease limits this first use."""
    with bench(age=window["age_s"], delay=window["observed_elapsed_ms"]*MS) as lab:
        lab.sender.poll(clock_trusted=True)
        lab.tick = at
        states = consume(lab)
        check(len(set(states.values())) == 1, "inconsistent first use")
        return states["A"]


def next_poll(window):
    """A first use before invalidation, another during it, then a new marker."""
    with bench(age=window["age_s"], delay=window["observed_elapsed_ms"]*MS) as lab:
        lab.sender.poll(clock_trusted=True)
        lab.tick = (window["next_probe_ms"]-window["first_ready_ms"])*MS-1
        before = lab.read(lab.ports["A"])
        check(lab.ports["A"]._sequence == 1, "first publication")
        during = {}
        original = lab.exchange

        def exchange(*args):
            during.update(consume(lab))
            return original(*args)

        lab.tick += 1
        with patch.object(lab, "exchange", exchange):
            lab.sender.poll(clock_trusted=True)
        lab.tick += 1
        after = consume(lab)
        check(all(port._sequence == 2 for port in lab.ports.values()), "new publication")
        return dict(before_A=before, during=during, after_new_marker=after)


def boundaries(window):
    # ±1 ns are injected boundary cases, never the resolution of the trace.
    def around(key):
        return [selected_cost(window, window[key]*MS+offset) for offset in (-1, 0, 1)]

    return dict(window=window["window"],
                delayed_next_poll=dict(extra_to_next_probe=around("until_next_probe_ms"),
                                       extra_to_lease=around("until_lease_limit_ms"),
                                       use_at_lease=[first_use(window, LIFETIME_NS+d)
                                                     for d in (-1, 0, 1)]),
                on_schedule=next_poll(window))


def idle():
    """A and B drain every publication. R skips two after initial success."""
    probes, _, windows = archive()
    start = windows[0]["first_ready_ms"]
    times = [p["elapsed_ms"] for p in probes if p["elapsed_ms"] >= start][:5]
    with bench(age=windows[0]["age_s"], delay=windows[0]["observed_elapsed_ms"]*MS) as lab:
        rows = []
        for i, t in enumerate(times):
            lab.tick = t*MS
            lab.sender.poll(clock_trusted=True)
            states = {name: lab.read(port) if name != "R" or i not in (1, 2) else None
                      for name, port in lab.ports.items()}
            rows.append(dict(probe_ms=t, states=states, relay_sequence=lab.ports["R"]._sequence))
        return rows


def continuous():
    """Independent synthetic control: unchanged head, ready for over 300 s."""
    with bench() as lab:
        reads = []
        for t in range(0, 306, 5):
            lab.tick = t*SECOND
            lab.batches.clear()
            lab.sender.poll(clock_trusted=True)
            check(lab.batches[0] == ["eth_syncing"], "missing continuous probe")
            check(set(consume(lab).values()) == {"ACCEPT"}, "lost continuous publication")
            if len(lab.batches) > 1:
                reads.append(dict(at_s=t, requests=sum(map(len, lab.batches[1:])),
                                  batches=len(lab.batches)-1,
                                  age_s=lab.wall()-lab.store.get().execution.timestamp))
            if t == 295:
                lab.tick = 300*SECOND-1
                lab.batches.clear()
                lab.sender.poll(clock_trusted=True)
                check(not lab.batches and set(consume(lab).values()) == {"ACCEPT"}
                      and lab.source._polled_ns == 295*SECOND, "early lease renewal")
        return reads


def report():
    run = replay()
    files = ("publication_budget.py", "reader.py", "snapshots.py", "state_pipe.py",
             "cadence.py", "freshness.py", "registry_scope.py", "audit.py", "audit.mjs",
             "registry.mjs", "proof.mjs", "inclusion.mjs", "decision.py",
             "review.py", "preflight/result.json", "../bcp02-reg-001-lc/protocol.json")
    sources = {key: HERE/key for key in files}
    sources["window_delivery.py"] = Path(__file__)
    for key in ("lightclient/bcp02/light.py", "lightclient/bcp02/tests/test_light.py",
                "adapters/bcp02/reader.py", "adapters/bcp02/tests/fixtures.py",
                "adapters/bcp02/tests/contract-reads.json", "integration/bcp02/runtime.py",
                "integration/bcp02/tests/cycle_fixture.py", "integration/bcp02/tests/contract-reads.json",
                "bcp/core.py"):
        sources["../../"+key] = HERE.parents[1]/key
    return dict(
        scope="Offline synthetic A/R/B, local signed pipes and in-memory BCP frames. No live NET-001-L.",
        timing=("Only the probe schedule and deployment elapsed times are archived (ms). "
                "The first elapsed time includes bootstrap. Replay assigns those totals to "
                "the outer probe, with zero synthetic processing cost elsewhere. Additional "
                "costs and all boundary offsets are simulated. Fourth duration unknown."),
        trace_sha256=DIGEST,
        source_sha256={key: sha256(p.read_bytes()).hexdigest() for key, p in sources.items()},
        replay=run,
        boundary_offsets_ns=[-1, 0, 1],
        boundaries=[boundaries(w) for w in run["windows"]],
        idle_relay=idle(),
        continuous_ready_unchanged_head=continuous())


if __name__ == "__main__":
    print(json.dumps(report(), indent=2))
