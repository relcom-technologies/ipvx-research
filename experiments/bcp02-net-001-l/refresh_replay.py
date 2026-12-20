"""Compare the two NET-001-L schedules on the archived 20 December sample times.

Only the two pinned journals describe a live, deployment-only check. Transfers
use a synthetic selection with new block hashes. The measured elapsed times are
inputs to the model, not predictions of full-selection latency.
"""
from contextlib import closing
from hashlib import sha256
import json
from types import SimpleNamespace
from unittest.mock import patch

from adapters.bcp02.codec import hx
from audit_diagnostic import report as diagnostic
from cadence import check, unique
from publication_budget import bench
from reader import HERE, PROBE_SECONDS, READY_SECONDS
from window_delivery import MS, NODES, Traffic, configure


TRACE = HERE / "preflight" / "windows-20261220.jsonl"
STAGES = HERE / "preflight" / "stages-20261220.jsonl"
TRACE_SHA = "acde749ea46aa8b4364beea99f29da1bd9fbd383e2233a1442176393a79d686b"
STAGES_SHA = "daf55064ce0150bd6cbc62e8abde6a5af17f919ba60aa353ee8b798f637780c1"
PERIOD_MS = 300_000  # Historical unconditional interval, protocol 0.1.


def archive():
    trace, stages = TRACE.read_bytes(), STAGES.read_bytes()
    check(sha256(trace).hexdigest() == TRACE_SHA and sha256(stages).hexdigest() == STAGES_SHA,
          "unexpected diagnostic bytes")
    result = diagnostic(trace, stages)
    check(result["outcome"] == "COMPLETED"
          and result["verified_windows"] == result["closed_windows"] == 4,
          "incomplete diagnostic")
    rows = [json.loads(line, object_pairs_hook=unique) for line in trace.splitlines()]
    probes = [p for p in rows if p["event"] == "probe"]
    verified = [p for p in rows if p["event"] == "verified"]
    windows = [dict(w, window=i, observed_elapsed_ms=w["verified_ms"]-w["first_ready_ms"])
               for i, w in enumerate(result["cadence"]["windows"], 1)]
    return probes, verified, windows


def align(lab, verified):
    """Match only height and time differences, retaining local test states."""
    captured = lab.chain is lab.registry
    if captured:
        states = [lab.registry.states[hx(point.block_hash)] for point in lab.chain.points[1:]]
    configure(lab, verified)
    if captured:
        lab.registry.states = {hx(point.block_hash): state
                               for point, state in zip(lab.chain.points[1:], states, strict=True)}
    lab.chain.head = 1


def intervals(probes, windows):
    """Use completions for 0.1. Do not treat probes as successful reads."""
    result = []
    for left, right in zip(windows, windows[1:]):
        dt = right["verified_ms"] - left["verified_ms"]
        last = max(p["elapsed_ms"] for p in probes
                   if p["elapsed_ms"] < right["first_ready_ms"] and p["ready"])
        result.append(dict(between_verifications_ms=dt, beyond_300_ms=max(0, dt-PERIOD_MS),
                           between_ready_samples_ms=right["first_ready_ms"]-last))
    return result


def replay():
    probes, verified, windows = archive()
    openings = {w["first_ready_ms"]: w for w in windows}
    # A busy period spans this boundary in each of the three complete gaps.
    deadlines = iter(w["first_ready_ms"] + READY_SECONDS * 1000 for w in windows[:-1])
    deadline = next(deadlines, None)
    busy = []
    waiting = publications = peak_age = 0

    with bench() as lab:
        align(lab, verified)
        with closing(Traffic(lab)) as traffic, patch(
                "integration.bcp02.runtime.time", SimpleNamespace(monotonic=lab.monotonic)):
            for probe in probes:
                ms = probe["elapsed_ms"]
                if deadline is not None and deadline < ms:
                    # Use the preceding publication *between* polls. A packet
                    # must not trigger a new probe, read or lease extension.
                    check(lab.tick < deadline*MS and lab.chain.syncing and not probe["ready"],
                          "expected busy samples around the deadline")
                    lab.tick = deadline*MS
                    reads = len(lab.batches)
                    tick = lab.source._polled_ns
                    check(lab.source._reader._last_read_ns == (deadline-READY_SECONDS*1000)*MS,
                          "unexpected refresh before busy deadline")
                    transfer = traffic.transfer("busy " + str(deadline))
                    check(len(lab.batches) == reads and lab.source._polled_ns == tick
                          and lab.sender._sequence == publications, "packet refreshed state")
                    busy.append(dict(at_ms=deadline, since_probe_ms=deadline-tick//MS,
                                     age_s=lab.wall()-lab.head.timestamp, transfer=transfer))
                    deadline = next(deadlines, None)

                lab.tick = ms*MS
                lab.chain.syncing = False if probe["ready"] else {"busy": True}
                window = openings.get(ms)
                if window:
                    lab.chain.head = window["window"]
                    lab.head = lab.chain.points[lab.chain.head]
                    lab.remaining = window["observed_elapsed_ms"]*MS
                lab.batches.clear()
                point = lab.sender.poll(clock_trusted=True)
                check(lab.batches[0] == ["eth_syncing"], "missing readiness check")
                batches = lab.batches[1:]
                if window:
                    count = sum(map(len, batches))
                    check(count == lab.adapter._requests == 32 and len(batches) == 13,
                          "expected full selection")
                    check(lab.tick == window["verified_ms"]*MS
                          and lab.wall()-lab.head.timestamp == window["age_s"], "timing mismatch")
                    window.update(adapter_requests=count, adapter_batches=len(batches))
                else:
                    check(not batches, "unexpected full read")
                if point is None:
                    check(not publications and not probe["ready"], "missing state")
                    waiting += 1
                    continue
                publications += 1
                check(point == lab.head and lab.sender._sequence == publications, "wrong publication")
                peak_age = max(peak_age, lab.wall()-point.timestamp)
                for name, n in NODES.items():
                    view = traffic.state(n)
                    port = lab.ports[name]
                    check(view.latest.checkpoint == point and port._sequence == publications
                          and port._tick == ms*MS, "wrong receiver checkpoint or lease")
                if window:
                    window["transfer"] = traffic.transfer(window["window"])
                check(lab.batches[1:] == batches, "receiver initiated a read")

    check(deadline is None and len(busy) == len(windows)-1, "not all gaps checked")
    return dict(probes=len(probes), waiting_for_initial_state=waiting,
                publications_per_node=publications, reused=publications-len(windows),
                peak_age_at_publication_s=peak_age, openings=windows, busy_transfers=busy,
                observed_intervals=intervals(probes, windows))


def report():
    return dict(
        scope="Offline A/R/B control with unchanged permissions. No live delivery or authorization.",
        net_001_l="NOT_RUN", refresh_decision="open",
        input_sha256={TRACE.name: TRACE_SHA, STAGES.name: STAGES_SHA},
        costs=("Measured deployment-only spans injected into synthetic full reads. The first "
               "includes startup. Other processing and frame transfers take zero model time."),
        rules=dict(previous_unconditional_ms=PERIOD_MS, proposed_probe_s=PROBE_SECONDS,
                   proposed_continuous_ready_s=READY_SECONDS, proposed_read_on_opening=True),
        replay=replay())


if __name__ == "__main__":
    print(json.dumps(report(), indent=2))
